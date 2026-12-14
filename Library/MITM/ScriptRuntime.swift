#if !os(tvOS)
    import Foundation
    import JavaScriptCore
    import Network

    public enum ScriptRequestOutcome: Sendable {
        case passthrough
        case shortCircuit(MITMHTTPResponse)
        case modifiedRequest(MITMHTTPRequest)
    }

    /// Bounded, short-lived JavaScriptCore runtime for Surge MITM scripts
    /// (`$request`, `$response`, `$done`, `$argument`, `$persistentStore`, `$httpClient`, `$notification`, `$environment`, `bodyBytes`).
    ///
    /// Designed for iOS 50MB NetworkExtension stability:
    /// - Serialized execution with fresh short-lived `JSContext` per run so JSC heap is reclaimed immediately.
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
        private let storeLock = NSLock()
        private var kvStore: [String: String] = [:]
        private let storeFileURL: URL?
        private let upstreamProxyPortProvider: () -> Int?
        private let logHandler: ((String) -> Void)?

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
            var doneResult: JSValue?
            defer {
                doneResult = nil
                ctx.setObject(nil, forKeyedSubscript: "$request" as NSString)
                ctx.setObject(nil, forKeyedSubscript: "$done" as NSString)
                JSGarbageCollect(ctx.jsGlobalContextRef)
                scheduleIdleVMCleanupLocked()
            }

            let semaphore = DispatchSemaphore(value: 0)
            var completed = false
            let completionLock = NSLock()

            configureCommonBridge(ctx: ctx, rule: rule)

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

            // Inject $done
            let doneBlock: @convention(block) (JSValue?) -> Void = { value in
                completionLock.lock()
                if !completed {
                    completed = true
                    doneResult = value
                    semaphore.signal()
                }
                completionLock.unlock()
            }
            ctx.setObject(doneBlock, forKeyedSubscript: "$done" as NSString)

            ctx.evaluateScript(source)

            #if os(iOS)
                let waitTimeout = min(rule.timeoutSeconds, 4.0)
            #else
                let waitTimeout = rule.timeoutSeconds
            #endif
            let waitResult = semaphore.wait(timeout: .now() + waitTimeout)
            if waitResult == .timedOut {
                logHandler?("(mitm-js) request script '\(rule.name)' timed out")
                return .passthrough
            }

            guard let result = doneResult, !result.isUndefined, !result.isNull, result.isObject else {
                return .passthrough
            }

            // Check Surge short-circuit: `$done({ response: { status, headers, body } })`
            if let respVal = result.forProperty("response"), !respVal.isUndefined, !respVal.isNull, respVal.isObject {
                let status = parseStatusCode(respVal.forProperty("status")) ?? 200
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
            var doneResult: JSValue?
            defer {
                doneResult = nil
                ctx.setObject(nil, forKeyedSubscript: "$request" as NSString)
                ctx.setObject(nil, forKeyedSubscript: "$response" as NSString)
                ctx.setObject(nil, forKeyedSubscript: "$done" as NSString)
                JSGarbageCollect(ctx.jsGlobalContextRef)
                scheduleIdleVMCleanupLocked()
            }

            let semaphore = DispatchSemaphore(value: 0)
            var completed = false
            let completionLock = NSLock()

            configureCommonBridge(ctx: ctx, rule: rule)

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
            let doneBlock: @convention(block) (JSValue?) -> Void = { value in
                completionLock.lock()
                if !completed {
                    completed = true
                    doneResult = value
                    semaphore.signal()
                }
                completionLock.unlock()
            }
            ctx.setObject(doneBlock, forKeyedSubscript: "$done" as NSString)

            ctx.evaluateScript(source)

            #if os(iOS)
                let waitTimeout = min(rule.timeoutSeconds, 4.0)
            #else
                let waitTimeout = rule.timeoutSeconds
            #endif
            let waitResult = semaphore.wait(timeout: .now() + waitTimeout)
            if waitResult == .timedOut {
                logHandler?("(mitm-js) response script '\(rule.name)' timed out")
                return nil
            }

            guard let result = doneResult, !result.isUndefined, !result.isNull, result.isObject else {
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

        // MARK: - Surge & QX Global API Bridge

        private func configureCommonBridge(ctx: JSContext, rule: AdBlockScriptRule) {
            ctx.exceptionHandler = { [weak self] _, exception in
                if let msg = exception?.toString() {
                    self?.logHandler?("(mitm-js) [\(rule.name)] exception: \(msg)")
                }
            }

            // console.log / warn / error
            let logFn: @convention(block) (String) -> Void = { [weak self] msg in
                self?.logHandler?("(mitm-js) [\(rule.name)] \(msg)")
            }
            ctx.setObject(logFn, forKeyedSubscript: "__sba_log" as NSString)

            // $argument
            if let arg = rule.argument {
                ctx.setObject(arg, forKeyedSubscript: "$argument" as NSString)
            } else {
                ctx.setObject("", forKeyedSubscript: "$argument" as NSString)
            }

            // $environment
            #if os(macOS)
                let sysName = "macOS"
            #else
                let sysName = "iOS"
            #endif
            let envDict: [String: Any] = [
                "surge-version": "5.14.0",
                "surge-build": "2800",
                "system": sysName,
                "language": Locale.current.identifier,
            ]
            ctx.setObject(envDict, forKeyedSubscript: "$environment" as NSString)

            // $persistentStore & $prefs (QX)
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

            // $notification.post & $notify
            let notifyFn: @convention(block) (String, String, String) -> Void = { [weak self] title, subtitle, body in
                self?.logHandler?("(mitm-js-notify) \(title) | \(subtitle) | \(body)")
            }
            ctx.setObject(notifyFn, forKeyedSubscript: "__sba_notify" as NSString)

            // Base64 helpers (atob / btoa)
            let btoaFn: @convention(block) (String) -> String = { input in
                let bytes = input.unicodeScalars.map { UInt8($0.value & 0xFF) }
                return Data(bytes).base64EncodedString()
            }
            let atobFn: @convention(block) (String) -> String = { input in
                guard let data = Data(base64Encoded: input) else { return "" }
                return String(data.map { Character(UnicodeScalar($0)) })
            }
            ctx.setObject(btoaFn, forKeyedSubscript: "btoa" as NSString)
            ctx.setObject(atobFn, forKeyedSubscript: "atob" as NSString)

            // $httpClient / $task.fetch async bridge
            let httpFetchFn: @convention(block) (JSValue, JSValue) -> Void = { [weak self] reqVal, callbackVal in
                guard let self else { return }
                let method = reqVal.forProperty("method")?.toString() ?? "GET"
                let urlStr = reqVal.isString ? (reqVal.toString() ?? "") : (reqVal.forProperty("url")?.toString() ?? "")
                var headers: [String: String] = [:]
                if let hdrDict = reqVal.forProperty("headers")?.toDictionary() as? [String: Any] {
                    for (k, v) in hdrDict {
                        headers[k] = "\(v)"
                    }
                }
                let body = reqVal.forProperty("body").flatMap { $0.isUndefined || $0.isNull ? nil : $0.toString() }
                self.performSubrequest(method: method, urlString: urlStr, headers: headers, body: body) { err, status, resHeaders, resBody in
                    if let err {
                        callbackVal.call(withArguments: [err, NSNull(), NSNull()])
                    } else {
                        let respObj: [String: Any] = [
                            "status": status,
                            "statusCode": status,
                            "headers": resHeaders,
                        ]
                        callbackVal.call(withArguments: [NSNull(), respObj, resBody])
                    }
                }
            }
            ctx.setObject(httpFetchFn, forKeyedSubscript: "__sba_http_fetch" as NSString)

            // Bootstrap shim defining Surge globals: console, $persistentStore, $notification, $httpClient, setTimeout
            let shim = """
            var console = {
                log: function() { __sba_log(Array.prototype.slice.call(arguments).map(String).join(' ')); },
                info: function() { __sba_log(Array.prototype.slice.call(arguments).map(String).join(' ')); },
                warn: function() { __sba_log('[WARN] ' + Array.prototype.slice.call(arguments).map(String).join(' ')); },
                error: function() { __sba_log('[ERROR] ' + Array.prototype.slice.call(arguments).map(String).join(' ')); }
            };
            var $persistentStore = {
                read: function(key) { var v = __sba_store_read(String(key)); return v === undefined ? null : v; },
                write: function(val, key) { return __sba_store_write(val === null || val === undefined ? '' : String(val), String(key)); }
            };
            var $notification = {
                post: function(t, s, b) { __sba_notify(String(t || ''), String(s || ''), String(b || '')); }
            };
            function __makeHTTPMethod(method) {
                return function(opts, cb) {
                    var req = typeof opts === 'string' ? { url: opts, method: method } : Object.assign({}, opts, { method: method });
                    __sba_http_fetch(req, cb || function(){});
                };
            }
            var $httpClient = {
                get: __makeHTTPMethod('GET'),
                post: __makeHTTPMethod('POST'),
                put: __makeHTTPMethod('PUT'),
                delete: __makeHTTPMethod('DELETE'),
                head: __makeHTTPMethod('HEAD')
            };
            if (typeof setTimeout === 'undefined') {
                var setTimeout = function(fn) { try { fn(); } catch(e) {} return 0; };
                var clearTimeout = function() {};
            }
            """
            ctx.evaluateScript(shim)
        }

        // MARK: - TypedArray / Body Extraction Helpers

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
                if let extracted = extractTypedArrayBytes(bodyBytesVal) {
                    return extracted
                }
            }
            guard let bodyVal = obj.forProperty("body"), !bodyVal.isUndefined, !bodyVal.isNull else {
                return nil
            }
            if let extracted = extractTypedArrayBytes(bodyVal) {
                return extracted
            }
            if bodyVal.isString, let str = bodyVal.toString() {
                return Data(str.utf8)
            }
            return nil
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
                guard let ptr = JSObjectGetArrayBufferBytesPtr(ctxRef, valRef, nil) else { return nil }
                return Data(bytes: ptr, count: len)
            }
            let len = JSObjectGetTypedArrayByteLength(ctxRef, valRef, nil)
            let offset = JSObjectGetTypedArrayByteOffset(ctxRef, valRef, nil)
            guard let ptr = JSObjectGetTypedArrayBytesPtr(ctxRef, valRef, nil) else { return nil }
            return Data(bytes: ptr.advanced(by: offset), count: len)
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

        // MARK: - Subrequest ($httpClient / $task.fetch)

        private func performSubrequest(
            method: String,
            urlString: String,
            headers: [String: String],
            body: String?,
            completion: @escaping (String?, Int, [String: String], String) -> Void
        ) {
            guard let url = URL(string: urlString) else {
                completion("Invalid URL", 0, [:], "")
                return
            }
            var req = URLRequest(url: url, timeoutInterval: 4.0)
            req.httpMethod = method
            for (k, v) in headers {
                req.setValue(v, forHTTPHeaderField: k)
            }
            if let body {
                req.httpBody = Data(body.utf8)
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
                    completion(error.localizedDescription, 0, [:], "")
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
                let text = data.flatMap { String(data: $0, encoding: .utf8) } ?? ""
                completion(nil, status, outHeaders, text)
            }
            task.resume()
        }
    }
#endif
