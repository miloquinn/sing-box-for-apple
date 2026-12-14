#if !os(tvOS)
    import Compression
    import Foundation
    import JavaScriptCore
    import Network

    public enum ScriptRequestOutcome: Sendable {
        case passthrough
        case shortCircuit(MITMHTTPResponse)
        case modifiedRequest(MITMHTTPRequest)
    }

    /// Bounded, short-lived JavaScriptCore runtime for Surge MITM scripts
    /// (`$request`, `$response`, `$done`, `$argument`, `$persistentStore`, `$httpClient`, `$notification`, `$environment`, `$script`, `$utils`, `URL`, `URLSearchParams`, `TextEncoder`, `TextDecoder`, `bodyBytes`, timers).
    ///
    /// Designed for iOS 50MB NetworkExtension stability:
    /// - Serialized execution with fresh short-lived `JSContext` per run so JSC heap is reclaimed immediately.
    /// - All `JSContext` evaluations (initial script, timer callbacks, `$httpClient` completions) run exclusively
    ///   on `executionQueue` via a cooperative event-loop pump (`ScriptRunSession`) — zero cross-thread `JSContext` races
    ///   and zero queue deadlocks.
    /// - Strict timeout guard so buggy/infinite scripts never hang a connection.
    public final class ScriptRuntime: @unchecked Sendable {
        private let executionQueue = DispatchQueue(label: "io.nekohasekai.sfa.mitm.js", qos: .userInitiated)
        private var sharedVM: JSVirtualMachine?
        private var lastExecutionTime: Date = .distantPast
        private var idleCleanupWorkItem: DispatchWorkItem?
        #if os(iOS)
            // Avoid tearing down and recreating JSVirtualMachine every 10s during active browsing,
            // which leaks/fragments JSC bmalloc dirty pages in iOS NetworkExtension phys_footprint.
            private static let idleVMTimeoutSeconds: TimeInterval = 120
        #else
            private static let idleVMTimeoutSeconds: TimeInterval = 180
        #endif
        private static let maxDecompressedBytes = 4 * 1024 * 1024
        private let storeLock = NSLock()
        private var kvStore: [String: String] = [:]
        private let storeFileURL: URL?
        private let upstreamProxyPortProvider: () -> Int?
        private let logHandler: ((String) -> Void)?

        // MARK: - Single-Queue Event Loop Session

        /// Coordinates `$done`, `setTimeout`/`setInterval`, and `$httpClient` callbacks for a single script invocation.
        /// `executionQueue` pumps queued blocks while waiting for `$done` or overall script timeout, guaranteeing that
        /// `JSContext` is never touched from a background `URLSession` or GCD timer thread and never outlives the run.
        private final class ScriptRunSession: @unchecked Sendable {
            private struct TimerEntry {
                let id: Int
                var fireAt: Date
                let interval: TimeInterval?
                let callback: JSValue
                let args: [Any]
            }

            private let lock = NSLock()
            private let wakeSemaphore = DispatchSemaphore(value: 0)
            private var pendingBlocks: [() -> Void] = []
            private var timers: [Int: TimerEntry] = [:]
            private var nextTimerID: Int = 1
            private var isCompleted = false
            private var isClosed = false
            private(set) var doneCalled = false
            private(set) var doneResult: JSValue?

            func enqueue(_ block: @escaping () -> Void) {
                lock.lock()
                guard !isClosed else {
                    lock.unlock()
                    return
                }
                pendingBlocks.append(block)
                lock.unlock()
                wakeSemaphore.signal()
            }

            func complete(with value: JSValue?) {
                lock.lock()
                if !isCompleted && !isClosed {
                    isCompleted = true
                    doneCalled = true
                    doneResult = value
                    timers.removeAll()
                }
                lock.unlock()
                wakeSemaphore.signal()
            }

            func scheduleTimer(callback: JSValue, delayMs: Double, repeats: Bool, args: [Any]) -> Int {
                let clampedMs = max(0.0, min(delayMs.isFinite ? delayMs : 0.0, 60_000.0))
                let intervalSec = max(0.001, clampedMs / 1000.0)
                let fireDate = Date().addingTimeInterval(clampedMs / 1000.0)

                lock.lock()
                guard !isCompleted && !isClosed, timers.count < 256 else {
                    lock.unlock()
                    return 0
                }
                let id = nextTimerID
                nextTimerID += 1
                timers[id] = TimerEntry(
                    id: id,
                    fireAt: fireDate,
                    interval: repeats ? intervalSec : nil,
                    callback: callback,
                    args: args
                )
                lock.unlock()
                wakeSemaphore.signal()
                return id
            }

            func cancelTimer(id: Int) {
                lock.lock()
                timers.removeValue(forKey: id)
                lock.unlock()
            }

            /// Runs on `executionQueue` until `complete(with:)` is invoked or `deadline` expires.
            /// Returns `true` if `$done` completed before timeout, `false` on timeout.
            func pumpUntilDone(deadline: Date) -> Bool {
                while true {
                    var blocksToRun: [() -> Void] = []
                    var dueTimers: [TimerEntry] = []
                    var nextWait: TimeInterval = 0

                    let now = Date()
                    lock.lock()
                    if !pendingBlocks.isEmpty {
                        blocksToRun = pendingBlocks
                        pendingBlocks.removeAll(keepingCapacity: true)
                    }
                    if !isCompleted && !timers.isEmpty {
                        let dueIDs = timers.values
                            .filter { $0.fireAt <= now }
                            .sorted { $0.fireAt == $1.fireAt ? $0.id < $1.id : $0.fireAt < $1.fireAt }
                            .map(\.id)
                        for id in dueIDs {
                            guard var entry = timers[id] else { continue }
                            dueTimers.append(entry)
                            if let interval = entry.interval {
                                entry.fireAt = max(now.addingTimeInterval(interval), entry.fireAt.addingTimeInterval(interval))
                                timers[id] = entry
                            } else {
                                timers.removeValue(forKey: id)
                            }
                        }
                    }

                    if isCompleted && blocksToRun.isEmpty {
                        lock.unlock()
                        return true
                    }

                    if blocksToRun.isEmpty && dueTimers.isEmpty {
                        let remaining = deadline.timeIntervalSince(now)
                        if remaining <= 0 {
                            isClosed = true
                            timers.removeAll()
                            pendingBlocks.removeAll()
                            lock.unlock()
                            return false
                        }
                        if let earliestTimer = timers.values.min(by: { $0.fireAt < $1.fireAt }) {
                            nextWait = max(0.0, min(remaining, earliestTimer.fireAt.timeIntervalSince(now)))
                        } else {
                            nextWait = remaining
                        }
                    }
                    lock.unlock()

                    if !blocksToRun.isEmpty || !dueTimers.isEmpty {
                        for block in blocksToRun {
                            lock.lock()
                            let doneNow = isCompleted || isClosed
                            lock.unlock()
                            if doneNow { break }
                            block()
                        }
                        for timer in dueTimers {
                            lock.lock()
                            let doneNow = isCompleted || isClosed
                            lock.unlock()
                            if doneNow { break }
                            _ = timer.callback.call(withArguments: timer.args)
                        }
                        continue
                    }

                    _ = wakeSemaphore.wait(timeout: .now() + nextWait)
                }
            }

            func shutdown() {
                lock.lock()
                isClosed = true
                timers.removeAll()
                pendingBlocks.removeAll()
                doneResult = nil
                lock.unlock()
            }
        }

        public convenience init(workingPath: String? = nil, upstreamProxyPort: Int? = nil, logHandler: ((String) -> Void)? = nil) {
            self.init(workingPath: workingPath, upstreamProxyPortProvider: { upstreamProxyPort }, logHandler: logHandler)
        }

        public init(workingPath: String? = nil, upstreamProxyPortProvider: @escaping () -> Int?, logHandler: ((String) -> Void)? = nil) {
            self.upstreamProxyPortProvider = upstreamProxyPortProvider
            self.logHandler = logHandler
            if let workingPath, !workingPath.isEmpty {
                let url = URL(fileURLWithPath: workingPath).appendingPathComponent("adblock_kvstore.json")
                storeFileURL = url
                if let data = try? Data(contentsOf: url),
                   let loaded = try? JSONDecoder().decode([String: String].self, from: data)
                {
                    kvStore = loaded
                }
            } else {
                storeFileURL = nil
            }
        }

        deinit {
            idleCleanupWorkItem?.cancel()
            idleCleanupWorkItem = nil
            sharedVM = nil
        }

        private func ensureVirtualMachine() -> JSVirtualMachine? {
            idleCleanupWorkItem?.cancel()
            idleCleanupWorkItem = nil
            lastExecutionTime = Date()
            if let vm = sharedVM {
                return vm
            }
            let vm = JSVirtualMachine()
            sharedVM = vm
            return vm
        }

        private func scheduleIdleVMCleanupLocked() {
            idleCleanupWorkItem?.cancel()
            let workItem = DispatchWorkItem { [weak self] in
                guard let self else { return }
                self.sharedVM = nil
                self.idleCleanupWorkItem = nil
            }
            idleCleanupWorkItem = workItem
            executionQueue.asyncAfter(deadline: .now() + Self.idleVMTimeoutSeconds, execute: workItem)
        }

        public func releaseVirtualMachineNow() {
            executionQueue.async { [weak self] in
                guard let self else { return }
                self.idleCleanupWorkItem?.cancel()
                self.idleCleanupWorkItem = nil
                self.sharedVM = nil
            }
        }

        public func handleMemoryPressure(critical: Bool) {
            executionQueue.async { [weak self] in
                guard let self, self.sharedVM != nil else { return }
                // Under critical pressure or when idle >= 15s, drop the VM; during active bursts on mere warning,
                // avoid destroy+recreate thrashing which inflates JSC bmalloc dirty pages.
                if critical || Date().timeIntervalSince(self.lastExecutionTime) >= 15 {
                    self.idleCleanupWorkItem?.cancel()
                    self.idleCleanupWorkItem = nil
                    self.sharedVM = nil
                }
            }
        }

        // MARK: - Request Script

        public func executeRequestScript(
            rule: AdBlockScriptRule,
            source: String,
            request: MITMHTTPRequest
        ) -> ScriptRequestOutcome {
            executionQueue.sync {
                autoreleasepool {
                    runRequestScriptLocked(rule: rule, source: source, request: request)
                }
            }
        }

        private func runRequestScriptLocked(
            rule: AdBlockScriptRule,
            source: String,
            request: MITMHTTPRequest
        ) -> ScriptRequestOutcome {
            guard let vm = ensureVirtualMachine(), let ctx = JSContext(virtualMachine: vm) else {
                return .passthrough
            }
            let session = ScriptRunSession()
            defer {
                session.shutdown()
                teardownBridgeGlobals(ctx: ctx)
                JSGarbageCollect(ctx.jsGlobalContextRef)
                scheduleIdleVMCleanupLocked()
            }

            configureCommonBridge(ctx: ctx, rule: rule, scriptType: "http-request", session: session)

            // Inject $request
            let reqObj = JSValue(newObjectIn: ctx)!
            reqObj.setObject(request.url, forKeyedSubscript: "url" as NSString)
            reqObj.setObject(request.method, forKeyedSubscript: "method" as NSString)
            reqObj.setObject(request.headersDictionary, forKeyedSubscript: "headers" as NSString)
            if rule.requiresBody && !request.body.isEmpty {
                let needsBodyBytes = rule.binaryBodyMode || source.contains("bodyBytes")
                let bodyBytesVal: JSValue? = needsBodyBytes ? makeUint8Array(from: request.body, in: ctx) : nil
                if rule.binaryBodyMode {
                    reqObj.setObject(bodyBytesVal, forKeyedSubscript: "body" as NSString)
                } else {
                    reqObj.setObject(String(data: request.body, encoding: .utf8) ?? "", forKeyedSubscript: "body" as NSString)
                }
                if let bodyBytesVal {
                    reqObj.setObject(bodyBytesVal, forKeyedSubscript: "bodyBytes" as NSString)
                }
            }
            ctx.setObject(reqObj, forKeyedSubscript: "$request" as NSString)

            // Inject $done (distinguishing `$done()` with 0 args vs `$done({})`)
            let doneBlock: @convention(block) () -> Void = { [weak session] in
                let args = JSContext.currentArguments() as? [JSValue] ?? []
                session?.complete(with: args.first)
            }
            ctx.setObject(doneBlock, forKeyedSubscript: "$done" as NSString)

            #if os(iOS)
                let waitTimeout = min(rule.timeoutSeconds, 4.0)
            #else
                let waitTimeout = rule.timeoutSeconds
            #endif
            let deadline = Date().addingTimeInterval(waitTimeout)

            ctx.evaluateScript(source)

            if !session.pumpUntilDone(deadline: deadline) {
                logHandler?("(mitm-js) request script '\(rule.name)' timed out")
                return .passthrough
            }

            guard let result = session.doneResult, !result.isUndefined, !result.isNull, result.isObject else {
                return .passthrough
            }

            // Check Surge abort: `$done({ abort: true })` -> reject cleanly with empty 502 / passthrough-safe short-circuit
            if let abortVal = result.forProperty("abort"), abortVal.isBoolean, abortVal.toBool() {
                return .shortCircuit(MITMHTTPResponse(statusCode: 502, headers: [MITMHTTPHeader(name: "Content-Length", value: "0")], body: Data()))
            }

            // Check Surge short-circuit: `$done({ response: { status, headers, body } })`
            if let respVal = result.forProperty("response"), !respVal.isUndefined, !respVal.isNull, respVal.isObject {
                let status = parseStatusCode(respVal.forProperty("status")) ?? parseStatusCode(respVal.forProperty("statusCode")) ?? 200
                var headers: [MITMHTTPHeader] = []
                if let hdrDict = respVal.forProperty("headers")?.toDictionary() as? [String: Any] {
                    for (k, v) in hdrDict {
                        headers.append(MITMHTTPHeader(name: k, value: "\(v)"))
                    }
                }
                let bodyData = extractBodyData(from: respVal) ?? Data()
                var response = MITMHTTPResponse(statusCode: status, headers: headers, body: bodyData)
                response.removeHeader(named: "Transfer-Encoding")
                response.setHeader(named: "Content-Length", value: "\(bodyData.count)")
                return .shortCircuit(response)
            }

            // Check QX direct response short-circuit when `status` is set on request script result
            if let status = parseStatusCode(result.forProperty("status")) {
                var headers: [MITMHTTPHeader] = []
                if let hdrDict = result.forProperty("headers")?.toDictionary() as? [String: Any] {
                    for (k, v) in hdrDict {
                        headers.append(MITMHTTPHeader(name: k, value: "\(v)"))
                    }
                }
                let bodyData = extractBodyData(from: result) ?? Data()
                var response = MITMHTTPResponse(statusCode: status, headers: headers, body: bodyData)
                response.removeHeader(named: "Transfer-Encoding")
                response.setHeader(named: "Content-Length", value: "\(bodyData.count)")
                return .shortCircuit(response)
            }

            // Otherwise, mutate request url / headers / body
            var modified = request
            var didChange = false

            if let newURLVal = result.forProperty("url"), newURLVal.isString, let newURL = newURLVal.toString(), !newURL.isEmpty, newURL != request.url {
                if let parsed = URL(string: newURL) {
                    modified.url = newURL
                    if let host = parsed.host, !host.isEmpty {
                        modified.host = host
                        modified.port = parsed.port ?? (parsed.scheme?.lowercased() == "https" ? 443 : 80)
                        modified.isTLS = parsed.scheme?.lowercased() == "https"
                    }
                    var path = parsed.path.isEmpty ? "/" : parsed.path
                    if let q = parsed.query, !q.isEmpty { path += "?\(q)" }
                    modified.path = path
                    didChange = true
                }
            }
            if let hdrVal = result.forProperty("headers"), !hdrVal.isUndefined, !hdrVal.isNull,
               let hdrDict = hdrVal.toDictionary() as? [String: Any]
            {
                var strDict: [String: String] = [:]
                for (k, v) in hdrDict {
                    strDict[k] = "\(v)"
                }
                modified.replaceHeaders(from: strDict)
                didChange = true
            }
            if let bodyData = extractBodyData(from: result) {
                modified.body = bodyData
                modified.removeHeader(named: "Transfer-Encoding")
                modified.setHeader(named: "Content-Length", value: "\(bodyData.count)")
                didChange = true
            }

            return didChange ? .modifiedRequest(modified) : .passthrough
        }

        // MARK: - Response Script

        public func executeResponseScript(
            rule: AdBlockScriptRule,
            source: String,
            request: MITMHTTPRequest,
            response: MITMHTTPResponse
        ) -> MITMHTTPResponse? {
            executionQueue.sync {
                autoreleasepool {
                    runResponseScriptLocked(rule: rule, source: source, request: request, response: response)
                }
            }
        }

        private func runResponseScriptLocked(
            rule: AdBlockScriptRule,
            source: String,
            request: MITMHTTPRequest,
            response: MITMHTTPResponse
        ) -> MITMHTTPResponse? {
            guard let vm = ensureVirtualMachine(), let ctx = JSContext(virtualMachine: vm) else {
                return nil
            }
            let session = ScriptRunSession()
            defer {
                session.shutdown()
                teardownBridgeGlobals(ctx: ctx)
                JSGarbageCollect(ctx.jsGlobalContextRef)
                scheduleIdleVMCleanupLocked()
            }

            configureCommonBridge(ctx: ctx, rule: rule, scriptType: "http-response", session: session)

            // Inject $request
            let reqObj = JSValue(newObjectIn: ctx)!
            reqObj.setObject(request.url, forKeyedSubscript: "url" as NSString)
            reqObj.setObject(request.method, forKeyedSubscript: "method" as NSString)
            reqObj.setObject(request.headersDictionary, forKeyedSubscript: "headers" as NSString)
            ctx.setObject(reqObj, forKeyedSubscript: "$request" as NSString)

            // Inject $response
            let resObj = JSValue(newObjectIn: ctx)!
            resObj.setObject(response.statusCode, forKeyedSubscript: "status" as NSString)
            resObj.setObject(response.statusCode, forKeyedSubscript: "statusCode" as NSString)
            resObj.setObject(response.headersDictionary, forKeyedSubscript: "headers" as NSString)

            if rule.requiresBody {
                let needsBodyBytes = rule.binaryBodyMode || source.contains("bodyBytes")
                let bodyBytesVal: JSValue? = needsBodyBytes ? makeUint8Array(from: response.body, in: ctx) : nil
                if rule.binaryBodyMode {
                    resObj.setObject(bodyBytesVal, forKeyedSubscript: "body" as NSString)
                } else if let text = String(data: response.body, encoding: .utf8) {
                    resObj.setObject(text, forKeyedSubscript: "body" as NSString)
                } else {
                    resObj.setObject("", forKeyedSubscript: "body" as NSString)
                }
                if let bodyBytesVal {
                    resObj.setObject(bodyBytesVal, forKeyedSubscript: "bodyBytes" as NSString)
                }
            }
            ctx.setObject(resObj, forKeyedSubscript: "$response" as NSString)

            // Inject $done
            let doneBlock: @convention(block) () -> Void = { [weak session] in
                let args = JSContext.currentArguments() as? [JSValue] ?? []
                session?.complete(with: args.first)
            }
            ctx.setObject(doneBlock, forKeyedSubscript: "$done" as NSString)

            #if os(iOS)
                let waitTimeout = min(rule.timeoutSeconds, 4.0)
            #else
                let waitTimeout = rule.timeoutSeconds
            #endif
            let deadline = Date().addingTimeInterval(waitTimeout)

            ctx.evaluateScript(source)

            if !session.pumpUntilDone(deadline: deadline) {
                logHandler?("(mitm-js) response script '\(rule.name)' timed out")
                return nil
            }

            guard let result = session.doneResult, !result.isUndefined, !result.isNull, result.isObject else {
                return nil
            }

            // Unwrap optional `{ response: { ... } }` envelope if script used it
            let payload: JSValue
            if let nested = result.forProperty("response"), !nested.isUndefined, !nested.isNull, nested.isObject {
                payload = nested
            } else {
                payload = result
            }

            var modified = response
            var didChange = false

            if let newStatus = parseStatusCode(payload.forProperty("status")) ?? parseStatusCode(payload.forProperty("statusCode")) {
                modified.statusCode = newStatus
                modified.reasonPhrase = MITMHTTPResponse.defaultReasonPhrase(for: newStatus)
                didChange = true
            }
            if let hdrVal = payload.forProperty("headers"), !hdrVal.isUndefined, !hdrVal.isNull,
               let hdrDict = hdrVal.toDictionary() as? [String: Any]
            {
                var strDict: [String: String] = [:]
                for (k, v) in hdrDict {
                    strDict[k] = "\(v)"
                }
                modified.replaceHeaders(from: strDict)
                didChange = true
            }
            if let bodyData = extractBodyData(from: payload) {
                modified.body = bodyData
                didChange = true
            }

            return didChange ? modified : nil
        }

        private func teardownBridgeGlobals(ctx: JSContext) {
            let keys: [NSString] = [
                "$request", "$response", "$done", "$argument", "$environment", "$script", "$utils",
                "$persistentStore", "$notification", "$httpClient",
                "__sba_log", "__sba_store_read", "__sba_store_write", "__sba_store_remove",
                "__sba_notify", "__sba_http_fetch", "__sba_ungzip", "__sba_gzip",
                "__sba_utf8_encode", "__sba_utf8_decode", "__sba_timer_set", "__sba_timer_clear",
            ]
            for key in keys {
                ctx.setObject(nil, forKeyedSubscript: key)
            }
        }

        // MARK: - Surge Global API & Web API Polyfill Bridge

        /// Sanitizes `$argument` before injecting into JS:
        /// - Returns `nil` when absent or empty so `$argument` remains `undefined` (matching real Surge;
        ///   injecting `""` breaks scripts that do `if (typeof $argument === "string") JSON.parse($argument)`).
        /// - Repairs truncated `"{` produced when an older parser split unescaped quotes on `argument="{"k":"v"}"`
        ///   so `JSON.parse($argument)` falls back to `{}` instead of throwing `SyntaxError: Expected '}'`.
        static func normalizedScriptArgument(_ raw: String?) -> String? {
            guard let raw else { return nil }
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { return nil }
            if trimmed == "{" {
                return "{}"
            }
            if trimmed == "[" {
                return "[]"
            }
            // Strip redundant outer quotes if an entire JSON object/array remained double-quoted.
            if trimmed.count >= 4, trimmed.hasPrefix("\""), trimmed.hasSuffix("\"") {
                let inner = String(trimmed.dropFirst().dropLast())
                if (inner.hasPrefix("{") && inner.hasSuffix("}")) || (inner.hasPrefix("[") && inner.hasSuffix("]")) {
                    return inner
                }
            }
            return raw
        }

        private func configureCommonBridge(
            ctx: JSContext,
            rule: AdBlockScriptRule,
            scriptType: String,
            session: ScriptRunSession
        ) {
            ctx.exceptionHandler = { [weak self] _, exception in
                if let msg = exception?.toString() {
                    self?.logHandler?("(mitm-js) [\(rule.name)] exception: \(msg)")
                }
            }

            // console.log / info / warn / error / debug
            let logFn: @convention(block) (String) -> Void = { [weak self] msg in
                self?.logHandler?("(mitm-js) [\(rule.name)] \(msg)")
            }
            ctx.setObject(logFn, forKeyedSubscript: "__sba_log" as NSString)

            // $argument: leave undefined when nil/empty (real Surge behavior)
            if let arg = Self.normalizedScriptArgument(rule.argument) {
                ctx.setObject(arg, forKeyedSubscript: "$argument" as NSString)
            }

            // $environment
            #if os(macOS)
                let sysName = "macOS"
                let deviceModel = "Mac"
            #else
                let sysName = "iOS"
                let deviceModel = "iPhone"
            #endif
            let rawLang = Locale.preferredLanguages.first ?? Locale.current.identifier
            let lang = rawLang.isEmpty ? "zh-Hans" : rawLang
            let envDict: [String: Any] = [
                "system": sysName,
                "surge-version": "5.14.0",
                "surge-build": "3100",
                "language": lang,
                "device-model": deviceModel,
            ]
            ctx.setObject(envDict, forKeyedSubscript: "$environment" as NSString)

            // $script (`$script.startTime` is a JS `Date` instance in Surge, supporting both
            // `(new Date() - $script.startTime) / 1e3` and arithmetic coercions)
            let startTimeMs = Date().timeIntervalSince1970 * 1000.0
            let scriptObj = JSValue(newObjectIn: ctx)!
            scriptObj.setObject(rule.name, forKeyedSubscript: "name" as NSString)
            scriptObj.setObject(scriptType, forKeyedSubscript: "type" as NSString)
            if let dateCtor = ctx.objectForKeyedSubscript("Date"),
               let startDate = dateCtor.construct(withArguments: [startTimeMs])
            {
                scriptObj.setObject(startDate, forKeyedSubscript: "startTime" as NSString)
            } else {
                scriptObj.setObject(startTimeMs / 1000.0, forKeyedSubscript: "startTime" as NSString)
            }
            ctx.setObject(scriptObj, forKeyedSubscript: "$script" as NSString)

            // $persistentStore
            let storeRead: @convention(block) (String) -> Any? = { [weak self] key in
                self?.readStore(key)
            }
            let storeWrite: @convention(block) (String, String) -> Bool = { [weak self] value, key in
                self?.writeStore(value, forKey: key) ?? false
            }
            let storeRemove: @convention(block) (String) -> Bool = { [weak self] key in
                self?.removeStore(key) ?? false
            }
            ctx.setObject(storeRead, forKeyedSubscript: "__sba_store_read" as NSString)
            ctx.setObject(storeWrite, forKeyedSubscript: "__sba_store_write" as NSString)
            ctx.setObject(storeRemove, forKeyedSubscript: "__sba_store_remove" as NSString)

            // $notification.post
            let notifyFn: @convention(block) (String, String, String) -> Void = { [weak self] title, subtitle, body in
                self?.logHandler?("(mitm-js-notify) \(title) | \(subtitle) | \(body)")
            }
            ctx.setObject(notifyFn, forKeyedSubscript: "__sba_notify" as NSString)

            // Base64 helpers (atob / btoa per WHATWG Latin1 binary-string semantics)
            let btoaFn: @convention(block) (JSValue) -> JSValue = { inputVal in
                guard let currentCtx = JSContext.current() else { return JSValue() }
                let str = inputVal.isUndefined ? "undefined" : (inputVal.toString() ?? "")
                var bytes: [UInt8] = []
                bytes.reserveCapacity(str.utf16.count)
                for codeUnit in str.utf16 {
                    if codeUnit > 0xFF {
                        currentCtx.exception = JSValue(newErrorFromMessage: "InvalidCharacterError: The string to be encoded contains characters outside of the Latin1 range.", in: currentCtx)
                        return JSValue(undefinedIn: currentCtx)
                    }
                    bytes.append(UInt8(codeUnit))
                }
                return JSValue(object: Data(bytes).base64EncodedString(), in: currentCtx)
            }
            let atobFn: @convention(block) (JSValue) -> JSValue = { inputVal in
                guard let currentCtx = JSContext.current() else { return JSValue() }
                let raw = (inputVal.isUndefined ? "undefined" : (inputVal.toString() ?? ""))
                    .filter { !$0.isWhitespace }
                    .replacingOccurrences(of: "-", with: "+")
                    .replacingOccurrences(of: "_", with: "/")
                let padded: String
                let rem = raw.count % 4
                if rem == 2 {
                    padded = raw + "=="
                } else if rem == 3 {
                    padded = raw + "="
                } else {
                    padded = raw
                }
                guard rem != 1, let data = Data(base64Encoded: padded) else {
                    currentCtx.exception = JSValue(newErrorFromMessage: "InvalidCharacterError: The string to be decoded is not correctly encoded.", in: currentCtx)
                    return JSValue(undefinedIn: currentCtx)
                }
                var utf16 = [UInt16]()
                utf16.reserveCapacity(data.count)
                for b in data {
                    utf16.append(UInt16(b))
                }
                let decoded = String(utf16CodeUnits: utf16, count: utf16.count)
                return JSValue(object: decoded, in: currentCtx)
            }
            ctx.setObject(btoaFn, forKeyedSubscript: "btoa" as NSString)
            ctx.setObject(atobFn, forKeyedSubscript: "atob" as NSString)

            // Native $utils.ungzip / $utils.gzip
            let ungzipFn: @convention(block) (JSValue) -> JSValue = { [weak self] inputVal in
                guard let self, let currentCtx = JSContext.current() else { return JSValue() }
                guard let rawData = self.extractBinaryInput(inputVal) else {
                    return self.makeUint8Array(from: Data(), in: currentCtx)
                }
                if rawData.isEmpty {
                    return self.makeUint8Array(from: Data(), in: currentCtx)
                }
                if let gunzipped = HTTPCompression.decompress(rawData, contentEncoding: "gzip", maxOutputBytes: Self.maxDecompressedBytes) {
                    return self.makeUint8Array(from: gunzipped, in: currentCtx)
                }
                if let inflated = HTTPCompression.decompress(rawData, contentEncoding: "deflate", maxOutputBytes: Self.maxDecompressedBytes) {
                    return self.makeUint8Array(from: inflated, in: currentCtx)
                }
                currentCtx.exception = JSValue(newErrorFromMessage: "$utils.ungzip: failed to decompress payload", in: currentCtx)
                return JSValue(undefinedIn: currentCtx)
            }
            let gzipFn: @convention(block) (JSValue) -> JSValue = { [weak self] inputVal in
                guard let self, let currentCtx = JSContext.current() else { return JSValue() }
                let rawData: Data
                if inputVal.isString, let str = inputVal.toString() {
                    rawData = Data(str.utf8)
                } else if let bin = self.extractBinaryInput(inputVal) {
                    rawData = bin
                } else {
                    rawData = Data()
                }
                guard let compressed = Self.gzipCompress(rawData) else {
                    currentCtx.exception = JSValue(newErrorFromMessage: "$utils.gzip: compression failed", in: currentCtx)
                    return JSValue(undefinedIn: currentCtx)
                }
                return self.makeUint8Array(from: compressed, in: currentCtx)
            }
            ctx.setObject(ungzipFn, forKeyedSubscript: "__sba_ungzip" as NSString)
            ctx.setObject(gzipFn, forKeyedSubscript: "__sba_gzip" as NSString)

            // Native UTF-8 TextEncoder / TextDecoder backing
            let utf8EncodeFn: @convention(block) (String) -> JSValue = { [weak self] str in
                guard let self, let currentCtx = JSContext.current() else { return JSValue() }
                return self.makeUint8Array(from: Data(str.utf8), in: currentCtx)
            }
            let utf8DecodeFn: @convention(block) (JSValue, Bool, Bool) -> JSValue = { [weak self] inputVal, fatal, ignoreBOM in
                guard let self, let currentCtx = JSContext.current() else { return JSValue() }
                if inputVal.isUndefined || inputVal.isNull {
                    return JSValue(object: "", in: currentCtx)
                }
                guard var data = self.extractBinaryInput(inputVal) else {
                    currentCtx.exception = JSValue(newErrorFromMessage: "TypeError: TextDecoder.decode input must be an ArrayBuffer or ArrayBufferView", in: currentCtx)
                    return JSValue(undefinedIn: currentCtx)
                }
                if !ignoreBOM, data.count >= 3,
                   data[data.startIndex] == 0xEF,
                   data[data.index(after: data.startIndex)] == 0xBB,
                   data[data.index(data.startIndex, offsetBy: 2)] == 0xBF
                {
                    data = data.dropFirst(3)
                }
                if fatal {
                    if let valid = String(data: data, encoding: .utf8) {
                        return JSValue(object: valid, in: currentCtx)
                    }
                    currentCtx.exception = JSValue(newErrorFromMessage: "TypeError: The encoded data was not valid UTF-8", in: currentCtx)
                    return JSValue(undefinedIn: currentCtx)
                }
                let decoded = String(decoding: data, as: UTF8.self)
                return JSValue(object: decoded, in: currentCtx)
            }
            ctx.setObject(utf8EncodeFn, forKeyedSubscript: "__sba_utf8_encode" as NSString)
            ctx.setObject(utf8DecodeFn, forKeyedSubscript: "__sba_utf8_decode" as NSString)

            // Event-loop timers (setTimeout / clearTimeout / setInterval / clearInterval)
            let timerSetFn: @convention(block) (JSValue, Double, Bool, JSValue) -> Int = { [weak session] fnVal, delayMs, repeats, argsVal in
                guard let session, !fnVal.isUndefined, !fnVal.isNull else { return 0 }
                var extraArgs: [Any] = []
                if argsVal.isArray {
                    let len = Int(argsVal.forProperty("length")?.toInt32() ?? 0)
                    if len > 0 {
                        extraArgs.reserveCapacity(len)
                        for idx in 0 ..< len {
                            if let item = argsVal.atIndex(idx) {
                                extraArgs.append(item)
                            }
                        }
                    }
                }
                return session.scheduleTimer(callback: fnVal, delayMs: delayMs, repeats: repeats, args: extraArgs)
            }
            let timerClearFn: @convention(block) (JSValue) -> Void = { [weak session] idVal in
                guard let session, idVal.isNumber else { return }
                let id = Int(idVal.toInt32())
                if id > 0 {
                    session.cancelTimer(id: id)
                }
            }
            ctx.setObject(timerSetFn, forKeyedSubscript: "__sba_timer_set" as NSString)
            ctx.setObject(timerClearFn, forKeyedSubscript: "__sba_timer_clear" as NSString)

            // $httpClient async bridge (marshals callback back onto `executionQueue` via `session.enqueue`)
            let httpFetchFn: @convention(block) (JSValue, JSValue) -> Void = { [weak self, weak session, weak ctx] reqVal, callbackVal in
                guard let self, let session else { return }
                let method = reqVal.forProperty("method")?.toString() ?? "GET"
                let urlStr = reqVal.isString ? (reqVal.toString() ?? "") : (reqVal.forProperty("url")?.toString() ?? "")
                var headers: [String: String] = [:]
                if let hdrDict = reqVal.forProperty("headers")?.toDictionary() as? [String: Any] {
                    for (k, v) in hdrDict {
                        headers[k] = "\(v)"
                    }
                }
                let binaryMode: Bool = {
                    if let bm = reqVal.forProperty("binary-mode"), !bm.isUndefined, !bm.isNull {
                        return bm.toBool()
                    }
                    if let bm2 = reqVal.forProperty("binaryMode"), !bm2.isUndefined, !bm2.isNull {
                        return bm2.toBool()
                    }
                    return false
                }()
                let timeoutSec: TimeInterval = {
                    if let t = reqVal.forProperty("timeout"), t.isNumber {
                        let v = t.toDouble()
                        if v.isFinite && v > 0 {
                            return min(max(v, 0.5), 10.0)
                        }
                    }
                    return 4.0
                }()
                var bodyData: Data?
                if let bodyVal = reqVal.forProperty("body"), !bodyVal.isUndefined, !bodyVal.isNull {
                    if let bin = self.extractBinaryInput(bodyVal) {
                        bodyData = bin
                    } else if bodyVal.isString, let s = bodyVal.toString() {
                        bodyData = Data(s.utf8)
                    } else if bodyVal.isObject,
                              let json = ctx?.objectForKeyedSubscript("JSON")?.invokeMethod("stringify", withArguments: [bodyVal])?.toString()
                    {
                        bodyData = Data(json.utf8)
                        if !headers.keys.contains(where: { $0.lowercased() == "content-type" }) {
                            headers["Content-Type"] = "application/json"
                        }
                    }
                }

                self.performSubrequest(
                    method: method,
                    urlString: urlStr,
                    headers: headers,
                    body: bodyData,
                    timeout: timeoutSec
                ) { [weak self, weak ctx] err, status, resHeaders, resData in
                    session.enqueue {
                        guard let self, let ctx else { return }
                        if let err {
                            _ = callbackVal.call(withArguments: [err, NSNull(), NSNull()])
                        } else {
                            let respObj: [String: Any] = [
                                "status": status,
                                "statusCode": status,
                                "headers": resHeaders,
                            ]
                            let bodyArg: Any
                            if binaryMode {
                                bodyArg = self.makeUint8Array(from: resData, in: ctx)
                            } else {
                                bodyArg = String(data: resData, encoding: .utf8) ?? String(decoding: resData, as: UTF8.self)
                            }
                            _ = callbackVal.call(withArguments: [NSNull(), respObj, bodyArg])
                        }
                    }
                }
            }
            ctx.setObject(httpFetchFn, forKeyedSubscript: "__sba_http_fetch" as NSString)

            ctx.evaluateScript(Self.polyfillBootstrapScript)
        }

        // MARK: - Embedded JS Polyfills (Surge APIs, Timers, TextEncoder/TextDecoder, WHATWG URL & URLSearchParams)

        private static let polyfillBootstrapScript: String = #"""
        (function(g) {
            "use strict";

            g.console = {
                log: function() { __sba_log(Array.prototype.slice.call(arguments).map(String).join(" ")); },
                info: function() { __sba_log(Array.prototype.slice.call(arguments).map(String).join(" ")); },
                debug: function() { __sba_log("[DEBUG] " + Array.prototype.slice.call(arguments).map(String).join(" ")); },
                warn: function() { __sba_log("[WARN] " + Array.prototype.slice.call(arguments).map(String).join(" ")); },
                error: function() { __sba_log("[ERROR] " + Array.prototype.slice.call(arguments).map(String).join(" ")); }
            };

            g.$persistentStore = {
                read: function(key) {
                    var v = __sba_store_read(String(key));
                    return v === undefined ? null : v;
                },
                write: function(val, key) {
                    return __sba_store_write(val === null || val === undefined ? "" : String(val), String(key));
                },
                remove: function(key) {
                    return __sba_store_remove(String(key));
                }
            };

            g.$notification = {
                post: function(t, s, b) {
                    __sba_notify(String(t ?? ""), String(s ?? ""), String(b ?? ""));
                }
            };

            g.$utils = {
                ungzip: function(bytes) { return __sba_ungzip(bytes); },
                gzip: function(bytes) { return __sba_gzip(bytes); },
                geoip: function() { return ""; },
                ipasn: function() { return ""; },
                ipaso: function() { return ""; }
            };

            function makeHTTPMethod(method) {
                return function(opts, cb) {
                    var req = typeof opts === "string"
                        ? { url: opts, method: method }
                        : Object.assign({}, opts, { method: method });
                    __sba_http_fetch(req, typeof cb === "function" ? cb : function() {});
                };
            }
            g.$httpClient = {
                get: makeHTTPMethod("GET"),
                post: makeHTTPMethod("POST"),
                put: makeHTTPMethod("PUT"),
                delete: makeHTTPMethod("DELETE"),
                head: makeHTTPMethod("HEAD"),
                options: makeHTTPMethod("OPTIONS"),
                patch: makeHTTPMethod("PATCH")
            };

            // Real event-loop timers serialized onto executionQueue
            g.setTimeout = function(fn, delay) {
                var cb = typeof fn === "function" ? fn : function() { (0, eval)(String(fn)); };
                var ms = Number(delay);
                if (!Number.isFinite(ms) || ms < 0) ms = 0;
                var extra = arguments.length > 2 ? Array.prototype.slice.call(arguments, 2) : [];
                return __sba_timer_set(cb, ms, false, extra);
            };
            g.clearTimeout = function(id) {
                if (id !== undefined && id !== null) __sba_timer_clear(Number(id));
            };
            g.setInterval = function(fn, delay) {
                var cb = typeof fn === "function" ? fn : function() { (0, eval)(String(fn)); };
                var ms = Number(delay);
                if (!Number.isFinite(ms) || ms < 0) ms = 0;
                var extra = arguments.length > 2 ? Array.prototype.slice.call(arguments, 2) : [];
                return __sba_timer_set(cb, ms, true, extra);
            };
            g.clearInterval = function(id) {
                if (id !== undefined && id !== null) __sba_timer_clear(Number(id));
            };

            // TextEncoder / TextDecoder (UTF-8 native backed)
            if (typeof g.TextEncoder === "undefined") {
                function TextEncoder() {}
                Object.defineProperty(TextEncoder.prototype, "encoding", {
                    get: function() { return "utf-8"; },
                    enumerable: true
                });
                TextEncoder.prototype.encode = function(input) {
                    return __sba_utf8_encode(input === undefined ? "" : String(input));
                };
                TextEncoder.prototype.encodeInto = function(source, destination) {
                    var bytes = __sba_utf8_encode(String(source ?? ""));
                    var len = Math.min(bytes.length, destination.length);
                    destination.set(bytes.subarray(0, len), 0);
                    return { read: String(source ?? "").length, written: len };
                };
                g.TextEncoder = TextEncoder;
            }

            if (typeof g.TextDecoder === "undefined") {
                function TextDecoder(label, options) {
                    var lbl = label === undefined ? "utf-8" : String(label).trim().toLowerCase();
                    if (lbl !== "utf-8" && lbl !== "utf8" && lbl !== "unicode-1-1-utf-8") {
                        throw new RangeError("TextDecoder: unsupported encoding '" + label + "'");
                    }
                    var opts = options && typeof options === "object" ? options : {};
                    this._fatal = Boolean(opts.fatal);
                    this._ignoreBOM = Boolean(opts.ignoreBOM);
                }
                Object.defineProperties(TextDecoder.prototype, {
                    encoding: { get: function() { return "utf-8"; }, enumerable: true },
                    fatal: { get: function() { return this._fatal; }, enumerable: true },
                    ignoreBOM: { get: function() { return this._ignoreBOM; }, enumerable: true }
                });
                TextDecoder.prototype.decode = function(input) {
                    if (input === undefined) return "";
                    return __sba_utf8_decode(input, this._fatal, this._ignoreBOM);
                };
                g.TextDecoder = TextDecoder;
            }

            // WHATWG URLSearchParams & URL
            function encodeFormComponent(str) {
                return encodeURIComponent(str).replace(/%20/g, "+").replace(/[!'()*~]/g, function(c) {
                    return c === "~" ? "~" : "%" + c.charCodeAt(0).toString(16).toUpperCase();
                });
            }
            function decodeFormComponent(str) {
                var s = str.replace(/\+/g, " ");
                try {
                    return decodeURIComponent(s);
                } catch (_) {
                    return s.replace(/%([0-9A-Fa-f]{2})/g, function(m, hex) {
                        try { return decodeURIComponent("%" + hex); } catch (_) { return m; }
                    });
                }
            }

            function URLSearchParams(init) {
                if (!(this instanceof URLSearchParams)) {
                    throw new TypeError("Constructor URLSearchParams requires 'new'");
                }
                this._list = [];
                this._url = null;
                this._updating = false;
                if (init === undefined || init === null) return;
                if (typeof init === "string") {
                    this._parseFromString(init);
                } else if (Array.isArray(init)) {
                    for (var i = 0; i < init.length; i++) {
                        var pair = init[i];
                        if (!pair || pair.length !== 2) {
                            throw new TypeError("URLSearchParams sequence element must be a [name, value] pair");
                        }
                        this._list.push([String(pair[0]), String(pair[1])]);
                    }
                } else if (typeof init === "object") {
                    if (init instanceof URLSearchParams) {
                        for (var j = 0; j < init._list.length; j++) {
                            this._list.push([init._list[j][0], init._list[j][1]]);
                        }
                    } else if (typeof Symbol !== "undefined" && Symbol.iterator && typeof init[Symbol.iterator] === "function") {
                        for (var item of init) {
                            if (!item || item.length !== 2) {
                                throw new TypeError("URLSearchParams iterator must yield [name, value] pairs");
                            }
                            this._list.push([String(item[0]), String(item[1])]);
                        }
                    } else {
                        var keys = Object.keys(init);
                        for (var k = 0; k < keys.length; k++) {
                            var key = keys[k];
                            this._list.push([String(key), String(init[key])]);
                        }
                    }
                } else {
                    this._parseFromString(String(init));
                }
            }

            URLSearchParams.prototype._parseFromString = function(raw) {
                this._list.length = 0;
                var q = raw.charAt(0) === "?" ? raw.slice(1) : raw;
                if (!q) return;
                var parts = q.split("&");
                for (var i = 0; i < parts.length; i++) {
                    var part = parts[i];
                    if (part.length === 0) continue;
                    var eq = part.indexOf("=");
                    var name, val;
                    if (eq === -1) {
                        name = decodeFormComponent(part);
                        val = "";
                    } else {
                        name = decodeFormComponent(part.slice(0, eq));
                        val = decodeFormComponent(part.slice(eq + 1));
                    }
                    this._list.push([name, val]);
                }
            };

            URLSearchParams.prototype._notify = function() {
                if (this._url && !this._updating) {
                    this._updating = true;
                    try {
                        var s = this.toString();
                        this._url._search = s ? "?" + s : "";
                    } finally {
                        this._updating = false;
                    }
                }
            };

            Object.defineProperty(URLSearchParams.prototype, "size", {
                get: function() { return this._list.length; },
                enumerable: true
            });

            URLSearchParams.prototype.append = function(name, value) {
                this._list.push([String(name), String(value)]);
                this._notify();
            };

            URLSearchParams.prototype.delete = function(name, value) {
                var k = String(name);
                var matchVal = arguments.length >= 2 && value !== undefined ? String(value) : undefined;
                var next = [];
                for (var i = 0; i < this._list.length; i++) {
                    var entry = this._list[i];
                    var remove = entry[0] === k && (matchVal === undefined || entry[1] === matchVal);
                    if (!remove) next.push(entry);
                }
                this._list = next;
                this._notify();
            };

            URLSearchParams.prototype.get = function(name) {
                var k = String(name);
                for (var i = 0; i < this._list.length; i++) {
                    if (this._list[i][0] === k) return this._list[i][1];
                }
                return null;
            };

            URLSearchParams.prototype.getAll = function(name) {
                var k = String(name);
                var out = [];
                for (var i = 0; i < this._list.length; i++) {
                    if (this._list[i][0] === k) out.push(this._list[i][1]);
                }
                return out;
            };

            URLSearchParams.prototype.has = function(name, value) {
                var k = String(name);
                var matchVal = arguments.length >= 2 && value !== undefined ? String(value) : undefined;
                for (var i = 0; i < this._list.length; i++) {
                    if (this._list[i][0] === k && (matchVal === undefined || this._list[i][1] === matchVal)) {
                        return true;
                    }
                }
                return false;
            };

            URLSearchParams.prototype.set = function(name, value) {
                var k = String(name), v = String(value);
                var found = false;
                var next = [];
                for (var i = 0; i < this._list.length; i++) {
                    if (this._list[i][0] === k) {
                        if (!found) {
                            next.push([k, v]);
                            found = true;
                        }
                    } else {
                        next.push(this._list[i]);
                    }
                }
                if (!found) next.push([k, v]);
                this._list = next;
                this._notify();
            };

            URLSearchParams.prototype.sort = function() {
                this._list.sort(function(a, b) {
                    return a[0] < b[0] ? -1 : (a[0] > b[0] ? 1 : 0);
                });
                this._notify();
            };

            URLSearchParams.prototype.toString = function() {
                var out = [];
                for (var i = 0; i < this._list.length; i++) {
                    out.push(encodeFormComponent(this._list[i][0]) + "=" + encodeFormComponent(this._list[i][1]));
                }
                return out.join("&");
            };

            URLSearchParams.prototype.forEach = function(cb, thisArg) {
                for (var i = 0; i < this._list.length; i++) {
                    cb.call(thisArg, this._list[i][1], this._list[i][0], this);
                }
            };

            URLSearchParams.prototype.entries = function() {
                var self = this, idx = 0;
                var iter = {
                    next: function() {
                        if (idx < self._list.length) {
                            var p = self._list[idx++];
                            return { value: [p[0], p[1]], done: false };
                        }
                        return { value: undefined, done: true };
                    }
                };
                if (typeof Symbol !== "undefined" && Symbol.iterator) {
                    iter[Symbol.iterator] = function() { return iter; };
                }
                return iter;
            };

            URLSearchParams.prototype.keys = function() {
                var self = this, idx = 0;
                var iter = {
                    next: function() {
                        if (idx < self._list.length) {
                            return { value: self._list[idx++][0], done: false };
                        }
                        return { value: undefined, done: true };
                    }
                };
                if (typeof Symbol !== "undefined" && Symbol.iterator) {
                    iter[Symbol.iterator] = function() { return iter; };
                }
                return iter;
            };

            URLSearchParams.prototype.values = function() {
                var self = this, idx = 0;
                var iter = {
                    next: function() {
                        if (idx < self._list.length) {
                            return { value: self._list[idx++][1], done: false };
                        }
                        return { value: undefined, done: true };
                    }
                };
                if (typeof Symbol !== "undefined" && Symbol.iterator) {
                    iter[Symbol.iterator] = function() { return iter; };
                }
                return iter;
            };

            if (typeof Symbol !== "undefined" && Symbol.iterator) {
                URLSearchParams.prototype[Symbol.iterator] = URLSearchParams.prototype.entries;
            }

            var DEFAULT_PORTS = { "http:": "80", "https:": "443", "ws:": "80", "wss:": "443", "ftp:": "21" };
            var SPECIAL_SCHEMES = { "http:": true, "https:": true, "ws:": true, "wss:": true, "ftp:": true, "file:": true };

            function normalizePath(path, isSpecial) {
                if (!path) return isSpecial ? "/" : "";
                var leadingSlash = path.charAt(0) === "/";
                if (isSpecial && !leadingSlash) path = "/" + path;
                var segs = path.split("/");
                var stack = [];
                for (var i = 0; i < segs.length; i++) {
                    var seg = segs[i];
                    if (seg === "." && i < segs.length - 1) {
                        continue;
                    } else if (seg === ".") {
                        stack.push("");
                    } else if (seg === "..") {
                        if (stack.length > 1 || (stack.length === 1 && stack[0] !== "")) {
                            stack.pop();
                        }
                        if (i === segs.length - 1) stack.push("");
                    } else {
                        stack.push(seg);
                    }
                }
                var joined = stack.join("/");
                if (isSpecial && joined.charAt(0) !== "/") joined = "/" + joined;
                return joined;
            }

            function splitHostPort(rawHost, protocol) {
                if (!rawHost) return { hostname: "", port: "" };
                var h = rawHost;
                var port = "";
                if (h.charAt(0) === "[") {
                    var closeIdx = h.indexOf("]");
                    if (closeIdx === -1) throw new TypeError("Invalid IPv6 URL host: " + rawHost);
                    var ipv6 = h.slice(0, closeIdx + 1).toLowerCase();
                    var rest = h.slice(closeIdx + 1);
                    if (rest.length > 0) {
                        if (rest.charAt(0) !== ":") throw new TypeError("Invalid host: " + rawHost);
                        port = rest.slice(1);
                    }
                    h = ipv6;
                } else {
                    var colonIdx = h.indexOf(":");
                    if (colonIdx !== -1) {
                        if (h.indexOf(":", colonIdx + 1) !== -1) {
                            throw new TypeError("Invalid unbracketed IPv6 host: " + rawHost);
                        }
                        port = h.slice(colonIdx + 1);
                        h = h.slice(0, colonIdx);
                    }
                    h = SPECIAL_SCHEMES[protocol] ? h.toLowerCase() : h;
                }
                if (port !== "") {
                    if (!/^\d+$/.test(port)) throw new TypeError("Invalid port: " + port);
                    var pNum = Number(port);
                    if (pNum > 65535) throw new TypeError("Port out of range: " + port);
                    port = String(pNum);
                    if (DEFAULT_PORTS[protocol] === port) port = "";
                }
                return { hostname: h, port: port };
            }

            function parseURLString(input, baseStr) {
                var str = String(input).trim();
                var base = baseStr !== undefined ? parseURLString(baseStr) : null;

                var schemeMatch = str.match(/^([A-Za-z][A-Za-z0-9+.-]*):(.*)$/);
                var protocol = "";
                var rest = "";
                var hasSlashes = false;

                if (schemeMatch) {
                    var candProto = schemeMatch[1].toLowerCase() + ":";
                    var candRest = schemeMatch[2];
                    if (base && candProto === base.protocol && SPECIAL_SCHEMES[candProto] && candRest.slice(0, 2) !== "//") {
                        // Relative URL sharing base's special scheme (e.g. "http:foo/bar")
                        protocol = base.protocol;
                        rest = candRest;
                    } else {
                        protocol = candProto;
                        rest = candRest;
                    }
                } else {
                    if (!base) throw new TypeError("Invalid URL: " + input);
                    protocol = base.protocol;
                    rest = str;
                }

                var isSpecial = Boolean(SPECIAL_SCHEMES[protocol]);
                if (isSpecial) rest = rest.replace(/\\/g, "/");

                // Extract hash
                var hash = "";
                var hashIdx = rest.indexOf("#");
                if (hashIdx !== -1) {
                    hash = rest.slice(hashIdx);
                    if (hash === "#") hash = "";
                    rest = rest.slice(0, hashIdx);
                }

                // Extract search
                var search = "";
                var qIdx = rest.indexOf("?");
                if (qIdx !== -1) {
                    search = rest.slice(qIdx);
                    if (search === "?") search = "";
                    rest = rest.slice(0, qIdx);
                }

                var username = "", password = "", hostname = "", port = "", pathname = "";

                if (rest.slice(0, 2) === "//" || (schemeMatch && isSpecial && (!base || protocol !== base.protocol || schemeMatch[2].slice(0, 2) === "//"))) {
                    hasSlashes = true;
                    while (rest.charAt(0) === "/") rest = rest.slice(1);
                    var slashIdx = rest.indexOf("/");
                    var authority = slashIdx === -1 ? rest : rest.slice(0, slashIdx);
                    var rawPath = slashIdx === -1 ? "" : rest.slice(slashIdx);

                    var atIdx = authority.lastIndexOf("@");
                    var hostPart = authority;
                    if (atIdx !== -1) {
                        var userInfo = authority.slice(0, atIdx);
                        hostPart = authority.slice(atIdx + 1);
                        var cIdx = userInfo.indexOf(":");
                        if (cIdx === -1) {
                            username = userInfo;
                        } else {
                            username = userInfo.slice(0, cIdx);
                            password = userInfo.slice(cIdx + 1);
                        }
                    }

                    if (protocol !== "file:" && hostPart === "") {
                        throw new TypeError("Invalid URL (empty host): " + input);
                    }
                    var hp = splitHostPort(hostPart, protocol);
                    hostname = hp.hostname;
                    port = hp.port;
                    pathname = normalizePath(rawPath || (isSpecial ? "/" : ""), isSpecial);
                } else if (!schemeMatch && base) {
                    hasSlashes = base.hasSlashes;
                    username = base.username;
                    password = base.password;
                    hostname = base.hostname;
                    port = base.port;
                    if (rest === "") {
                        pathname = base.pathname;
                        if (qIdx === -1) {
                            search = base.search;
                        }
                    } else if (rest.charAt(0) === "/") {
                        pathname = normalizePath(rest, isSpecial);
                    } else {
                        var baseDir = base.pathname;
                        var lastSlash = baseDir.lastIndexOf("/");
                        var merged = (lastSlash === -1 ? "/" : baseDir.slice(0, lastSlash + 1)) + rest;
                        pathname = normalizePath(merged, isSpecial);
                    }
                } else {
                    // Non-special scheme without `//` (e.g. `mailto:foo@bar`, `data:text/plain,hi`, `bilibili:foo?x=1`)
                    hasSlashes = false;
                    pathname = rest;
                }

                return {
                    protocol: protocol,
                    hasSlashes: hasSlashes,
                    username: username,
                    password: password,
                    hostname: hostname,
                    port: port,
                    pathname: pathname,
                    search: search,
                    hash: hash
                };
            }

            function URL(url, base) {
                if (!(this instanceof URL)) {
                    throw new TypeError("Constructor URL requires 'new'");
                }
                if (arguments.length === 0) {
                    throw new TypeError("Failed to construct 'URL': 1 argument required");
                }
                var baseStr = base !== undefined ? (base instanceof URL ? base.href : String(base)) : undefined;
                var parsed = parseURLString(url, baseStr);
                this._applyParsed(parsed);
                this._params = new URLSearchParams(this._search);
                this._params._url = this;
            }

            URL.prototype._applyParsed = function(p) {
                this._protocol = p.protocol;
                this._hasSlashes = p.hasSlashes;
                this._username = p.username;
                this._password = p.password;
                this._hostname = p.hostname;
                this._port = p.port;
                this._pathname = p.pathname;
                this._search = p.search;
                this._hash = p.hash;
            };

            URL.prototype._syncParamsFromSearch = function() {
                if (!this._params) return;
                this._params._updating = true;
                try {
                    this._params._parseFromString(this._search);
                } finally {
                    this._params._updating = false;
                }
            };

            URL.prototype._serialize = function() {
                var out = this._protocol;
                if (this._hasSlashes || this._hostname !== "" || SPECIAL_SCHEMES[this._protocol]) {
                    out += "//";
                    if (this._username !== "" || this._password !== "") {
                        out += this._username;
                        if (this._password !== "") out += ":" + this._password;
                        out += "@";
                    }
                    out += this._hostname;
                    if (this._port !== "") out += ":" + this._port;
                }
                out += this._pathname;
                out += this._search;
                out += this._hash;
                return out;
            };

            Object.defineProperties(URL.prototype, {
                href: {
                    get: function() { return this._serialize(); },
                    set: function(v) {
                        var p = parseURLString(v);
                        this._applyParsed(p);
                        this._syncParamsFromSearch();
                    },
                    enumerable: true
                },
                origin: {
                    get: function() {
                        if (this._protocol === "blob:") {
                            try { return new URL(this._pathname).origin; } catch (_) { return "null"; }
                        }
                        if (!SPECIAL_SCHEMES[this._protocol] || this._protocol === "file:") {
                            return "null";
                        }
                        return this._protocol + "//" + this.host;
                    },
                    enumerable: true
                },
                protocol: {
                    get: function() { return this._protocol; },
                    set: function(v) {
                        var m = String(v).trim().match(/^([A-Za-z][A-Za-z0-9+.-]*)/);
                        if (!m) return;
                        var nextProto = m[1].toLowerCase() + ":";
                        this._protocol = nextProto;
                        if (DEFAULT_PORTS[nextProto] && this._port === DEFAULT_PORTS[nextProto]) {
                            this._port = "";
                        }
                    },
                    enumerable: true
                },
                username: {
                    get: function() { return this._username; },
                    set: function(v) {
                        if (this._hostname === "" || this._protocol === "file:") return;
                        this._username = encodeURIComponent(String(v));
                    },
                    enumerable: true
                },
                password: {
                    get: function() { return this._password; },
                    set: function(v) {
                        if (this._hostname === "" || this._protocol === "file:") return;
                        this._password = encodeURIComponent(String(v));
                    },
                    enumerable: true
                },
                host: {
                    get: function() {
                        if (this._hostname === "") return "";
                        return this._port === "" ? this._hostname : this._hostname + ":" + this._port;
                    },
                    set: function(v) {
                        var s = String(v).trim();
                        if (!s) return;
                        var slash = s.indexOf("/");
                        if (slash !== -1) s = s.slice(0, slash);
                        try {
                            var hp = splitHostPort(s, this._protocol);
                            if (hp.hostname !== "") {
                                this._hostname = hp.hostname;
                                this._hasSlashes = true;
                                if (s.indexOf(":") !== -1 && (s.charAt(0) !== "[" || s.indexOf("]:") !== -1)) {
                                    this._port = hp.port;
                                }
                            }
                        } catch (_) {}
                    },
                    enumerable: true
                },
                hostname: {
                    get: function() { return this._hostname; },
                    set: function(v) {
                        var s = String(v).trim();
                        if (!s) return;
                        var slash = s.indexOf("/");
                        if (slash !== -1) s = s.slice(0, slash);
                        if (s.charAt(0) !== "[") {
                            var c = s.indexOf(":");
                            if (c !== -1) s = s.slice(0, c);
                        }
                        try {
                            var hp = splitHostPort(s, this._protocol);
                            if (hp.hostname !== "") {
                                this._hostname = hp.hostname;
                                this._hasSlashes = true;
                            }
                        } catch (_) {}
                    },
                    enumerable: true
                },
                port: {
                    get: function() { return this._port; },
                    set: function(v) {
                        if (this._hostname === "" || this._protocol === "file:") return;
                        var s = String(v).trim();
                        if (s === "") {
                            this._port = "";
                            return;
                        }
                        var m = s.match(/^(\d+)/);
                        if (!m) return;
                        var num = Number(m[1]);
                        if (num <= 65535) {
                            var pStr = String(num);
                            this._port = DEFAULT_PORTS[this._protocol] === pStr ? "" : pStr;
                        }
                    },
                    enumerable: true
                },
                pathname: {
                    get: function() { return this._pathname; },
                    set: function(v) {
                        var s = String(v);
                        var isSpecial = Boolean(SPECIAL_SCHEMES[this._protocol]);
                        if (isSpecial) s = s.replace(/\\/g, "/");
                        this._pathname = normalizePath(s, isSpecial || this._hasSlashes);
                    },
                    enumerable: true
                },
                search: {
                    get: function() { return this._search; },
                    set: function(v) {
                        var s = String(v);
                        if (s === "" || s === "?") {
                            this._search = "";
                        } else {
                            this._search = s.charAt(0) === "?" ? s : "?" + s;
                        }
                        this._syncParamsFromSearch();
                    },
                    enumerable: true
                },
                searchParams: {
                    get: function() { return this._params; },
                    enumerable: true
                },
                hash: {
                    get: function() { return this._hash; },
                    set: function(v) {
                        var s = String(v);
                        if (s === "" || s === "#") {
                            this._hash = "";
                        } else {
                            this._hash = s.charAt(0) === "#" ? s : "#" + s;
                        }
                    },
                    enumerable: true
                }
            });

            URL.prototype.toString = function() { return this._serialize(); };
            URL.prototype.toJSON = function() { return this._serialize(); };
            URL.canParse = function(url, base) {
                try {
                    new URL(url, base);
                    return true;
                } catch (_) {
                    return false;
                }
            };
            URL.parse = function(url, base) {
                try {
                    return new URL(url, base);
                } catch (_) {
                    return null;
                }
            };

            if (typeof g.URLSearchParams === "undefined") g.URLSearchParams = URLSearchParams;
            if (typeof g.URL === "undefined") g.URL = URL;
        })(typeof globalThis !== "undefined" ? globalThis : this);
        """#

        // MARK: - TypedArray, Binary Input & Gzip Helpers

        private func makeUint8Array(from data: Data, in ctx: JSContext) -> JSValue {
            let count = data.count
            guard let ctor = ctx.objectForKeyedSubscript("Uint8Array"),
                  let array = ctor.construct(withArguments: [count])
            else {
                return JSValue(undefinedIn: ctx)
            }
            if count > 0,
               let ptr = JSObjectGetTypedArrayBytesPtr(ctx.jsGlobalContextRef, array.jsValueRef, nil)
            {
                data.withUnsafeBytes { raw in
                    if let src = raw.baseAddress {
                        memcpy(ptr, src, count)
                    }
                }
            }
            return array
        }

        private func extractBodyData(from obj: JSValue) -> Data? {
            if let bodyBytesVal = obj.forProperty("bodyBytes"), !bodyBytesVal.isUndefined, !bodyBytesVal.isNull {
                if let extracted = extractBinaryInput(bodyBytesVal) {
                    return extracted
                }
            }
            guard let bodyVal = obj.forProperty("body"), !bodyVal.isUndefined, !bodyVal.isNull else {
                return nil
            }
            if let extracted = extractBinaryInput(bodyVal) {
                return extracted
            }
            if bodyVal.isString, let str = bodyVal.toString() {
                return Data(str.utf8)
            }
            return nil
        }

        /// Extracts raw bytes from `Uint8Array` (including `subarray` views with non-zero `byteOffset`),
        /// any TypedArray, `ArrayBuffer`, or `DataView`.
        private func extractBinaryInput(_ value: JSValue) -> Data? {
            if let direct = extractTypedArrayBytes(value) {
                return direct
            }
            // Handle `DataView` or duck-typed ArrayBufferView (`{ buffer, byteOffset, byteLength }`)
            guard value.isObject,
                  let bufferVal = value.forProperty("buffer"),
                  !bufferVal.isUndefined,
                  !bufferVal.isNull,
                  let fullBuffer = extractTypedArrayBytes(bufferVal)
            else {
                return nil
            }
            let offset = max(0, Int(value.forProperty("byteOffset")?.toInt32() ?? 0))
            let length = max(0, Int(value.forProperty("byteLength")?.toInt32() ?? Int32(fullBuffer.count - offset)))
            guard offset <= fullBuffer.count, offset + length <= fullBuffer.count else {
                return nil
            }
            return fullBuffer.subdata(in: offset ..< (offset + length))
        }

        private func extractTypedArrayBytes(_ value: JSValue) -> Data? {
            guard let ctxRef = value.context?.jsGlobalContextRef,
                  let valRef = value.jsValueRef
            else {
                return nil
            }
            let typedType = JSValueGetTypedArrayType(ctxRef, valRef, nil)
            if typedType == kJSTypedArrayTypeNone {
                return nil
            }
            if typedType == kJSTypedArrayTypeArrayBuffer {
                let len = JSObjectGetArrayBufferByteLength(ctxRef, valRef, nil)
                if len == 0 { return Data() }
                guard let ptr = JSObjectGetArrayBufferBytesPtr(ctxRef, valRef, nil) else { return nil }
                return Data(bytes: ptr, count: len)
            }
            let len = JSObjectGetTypedArrayByteLength(ctxRef, valRef, nil)
            if len == 0 { return Data() }
            let offset = JSObjectGetTypedArrayByteOffset(ctxRef, valRef, nil)
            guard let ptr = JSObjectGetTypedArrayBytesPtr(ctxRef, valRef, nil) else { return nil }
            return Data(bytes: ptr.advanced(by: offset), count: len)
        }

        /// Compresses `input` into a standard RFC 1952 gzip payload (10-byte header + raw DEFLATE via `COMPRESSION_ZLIB` + CRC32 + ISIZE).
        static func gzipCompress(_ input: Data) -> Data? {
            var rawDeflate = Data()
            if input.isEmpty {
                // RFC 1951 empty final fixed-Huffman block
                rawDeflate = Data([0x03, 0x00])
            } else {
                var stream = compression_stream(
                    dst_ptr: UnsafeMutablePointer<UInt8>.allocate(capacity: 1),
                    dst_size: 0,
                    src_ptr: UnsafePointer<UInt8>(bitPattern: 1)!,
                    src_size: 0,
                    state: nil
                )
                let dummyDst = stream.dst_ptr
                defer { dummyDst.deallocate() }

                guard compression_stream_init(&stream, COMPRESSION_STREAM_ENCODE, COMPRESSION_ZLIB) == COMPRESSION_STATUS_OK else {
                    return nil
                }
                defer { compression_stream_destroy(&stream) }

                let chunkSize = 16 * 1024
                let outBuf = UnsafeMutablePointer<UInt8>.allocate(capacity: chunkSize)
                defer { outBuf.deallocate() }

                let ok = input.withUnsafeBytes { rawBuffer -> Bool in
                    guard let baseAddress = rawBuffer.bindMemory(to: UInt8.self).baseAddress else {
                        return false
                    }
                    stream.src_ptr = baseAddress
                    stream.src_size = rawBuffer.count
                    while true {
                        stream.dst_ptr = outBuf
                        stream.dst_size = chunkSize
                        let status = compression_stream_process(&stream, Int32(COMPRESSION_STREAM_FINALIZE.rawValue))
                        let produced = chunkSize - stream.dst_size
                        if produced > 0 {
                            rawDeflate.append(outBuf, count: produced)
                        }
                        switch status {
                        case COMPRESSION_STATUS_END:
                            return true
                        case COMPRESSION_STATUS_OK:
                            if produced == 0 && stream.src_size == 0 {
                                return true
                            }
                        default:
                            return false
                        }
                    }
                }
                guard ok else { return nil }
            }

            let crc = crc32IEEE(input)
            var output = Data(capacity: 10 + rawDeflate.count + 8)
            // 10-byte RFC 1952 header: ID1=0x1f, ID2=0x8b, CM=8 (deflate), FLG=0, MTIME=0, XFL=0, OS=3 (Unix)
            output.append(contentsOf: [0x1F, 0x8B, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03])
            output.append(rawDeflate)
            var crcLE = crc.littleEndian
            var isizeLE = UInt32(truncatingIfNeeded: input.count).littleEndian
            withUnsafeBytes(of: &crcLE) { output.append(contentsOf: $0) }
            withUnsafeBytes(of: &isizeLE) { output.append(contentsOf: $0) }
            return output
        }

        private static func crc32IEEE(_ data: Data) -> UInt32 {
            var crc: UInt32 = 0xFFFF_FFFF
            for byte in data {
                crc ^= UInt32(byte)
                for _ in 0 ..< 8 {
                    crc = (crc & 1) != 0 ? (crc >> 1) ^ 0xEDB8_8320 : (crc >> 1)
                }
            }
            return crc ^ 0xFFFF_FFFF
        }

        private func parseStatusCode(_ value: JSValue?) -> Int? {
            guard let value, !value.isUndefined, !value.isNull else { return nil }
            if value.isNumber {
                let code = Int(value.toInt32())
                return (100 ... 599).contains(code) ? code : nil
            }
            if value.isString, let str = value.toString() {
                // Handle QX format `"HTTP/1.1 200 OK"` or plain `"200"`
                if let direct = Int(str.trimmingCharacters(in: .whitespaces)), (100 ... 599).contains(direct) {
                    return direct
                }
                let parts = str.split(separator: " ")
                if parts.count >= 2, let code = Int(parts[1]), (100 ... 599).contains(code) {
                    return code
                }
            }
            return nil
        }

        // MARK: - Persistent Store

        private func readStore(_ key: String) -> String? {
            storeLock.lock()
            defer { storeLock.unlock() }
            return kvStore[key]
        }

        private func writeStore(_ value: String, forKey key: String) -> Bool {
            storeLock.lock()
            // Cap store size to prevent unbounded growth in NetworkExtension
            if kvStore.count >= 256, kvStore[key] == nil {
                storeLock.unlock()
                return false
            }
            kvStore[key] = value
            let snapshot = kvStore
            storeLock.unlock()

            if let storeFileURL, let data = try? JSONEncoder().encode(snapshot) {
                try? data.write(to: storeFileURL, options: .atomic)
            }
            return true
        }

        private func removeStore(_ key: String) -> Bool {
            storeLock.lock()
            kvStore.removeValue(forKey: key)
            let snapshot = kvStore
            storeLock.unlock()

            if let storeFileURL, let data = try? JSONEncoder().encode(snapshot) {
                try? data.write(to: storeFileURL, options: .atomic)
            }
            return true
        }

        // MARK: - Subrequest ($httpClient)

        private func performSubrequest(
            method: String,
            urlString: String,
            headers: [String: String],
            body: Data?,
            timeout: TimeInterval = 4.0,
            completion: @escaping (String?, Int, [String: String], Data) -> Void
        ) {
            guard let url = URL(string: urlString) else {
                completion("Invalid URL", 0, [:], Data())
                return
            }
            var req = URLRequest(url: url, timeoutInterval: timeout)
            req.httpMethod = method
            for (k, v) in headers {
                req.setValue(v, forHTTPHeaderField: k)
            }
            if let body {
                req.httpBody = body
            }

            let config = URLSessionConfiguration.ephemeral
            config.urlCache = nil
            config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
            config.httpMaximumConnectionsPerHost = 2
            if let port = upstreamProxyPortProvider(), port > 0, port <= Int(UInt16.max) {
                if #available(iOS 17.0, macOS 14.0, *) {
                    if let nwPort = NWEndpoint.Port(rawValue: UInt16(port)) {
                        config.proxyConfigurations = [
                            ProxyConfiguration(socksv5Proxy: .hostPort(host: "127.0.0.1", port: nwPort)),
                        ]
                    }
                } else {
                    config.connectionProxyDictionary = [
                        "SOCKSEnable": 1,
                        "SOCKSProxy": "127.0.0.1",
                        "SOCKSPort": port,
                    ]
                }
            }
            let session = URLSession(configuration: config)
            let task = session.dataTask(with: req) { data, response, error in
                defer { session.finishTasksAndInvalidate() }
                if let error {
                    completion(error.localizedDescription, 0, [:], Data())
                    return
                }
                let http = response as? HTTPURLResponse
                let status = http?.statusCode ?? 200
                var outHeaders: [String: String] = [:]
                if let all = http?.allHeaderFields {
                    for (k, v) in all {
                        outHeaders["\(k)"] = "\(v)"
                    }
                }
                completion(nil, status, outHeaders, data ?? Data())
            }
            task.resume()
        }
    }
#endif
