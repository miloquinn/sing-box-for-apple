import Foundation
import GRDB

public final class AdBlockModule: Record, Identifiable, ObservableObject {
    public var id: Int64?
    public var mustID: Int64 {
        id!
    }

    @Published public var name: String
    @Published public var summary: String
    public var order: UInt32
    public var format: AdBlockModuleFormat
    public var sourceType: AdBlockModuleSourceType
    public var path: String
    @Published public var remoteURL: String?
    @Published public var enabled: Bool
    @Published public var lastUpdated: Date?

    public init(
        id: Int64? = nil,
        name: String,
        summary: String = "",
        order: UInt32 = 0,
        format: AdBlockModuleFormat = .auto,
        sourceType: AdBlockModuleSourceType = .local,
        path: String,
        remoteURL: String? = nil,
        enabled: Bool = true,
        lastUpdated: Date? = nil
    ) {
        self.id = id
        self.name = name
        self.summary = summary
        self.order = order
        self.format = format
        self.sourceType = sourceType
        self.path = path
        self.remoteURL = remoteURL
        self.enabled = enabled
        self.lastUpdated = lastUpdated
        super.init()
    }

    override public class var databaseTableName: String {
        "adblock_modules"
    }

    enum Columns: String, ColumnExpression {
        case id, name, summary, order, format, sourceType, path, remoteURL, enabled, lastUpdated
    }

    required init(row: Row) throws {
        id = row[Columns.id]
        name = row[Columns.name] ?? ""
        summary = row[Columns.summary] ?? ""
        order = row[Columns.order] ?? 0
        format = AdBlockModuleFormat(rawValue: row[Columns.format] ?? AdBlockModuleFormat.auto.rawValue) ?? .auto
        sourceType = AdBlockModuleSourceType(rawValue: row[Columns.sourceType] ?? AdBlockModuleSourceType.local.rawValue) ?? .local
        path = row[Columns.path] ?? ""
        remoteURL = row[Columns.remoteURL]
        enabled = row[Columns.enabled] ?? true
        lastUpdated = row[Columns.lastUpdated]
        try super.init(row: row)
    }

    override public func encode(to container: inout PersistenceContainer) throws {
        container[Columns.id] = id
        container[Columns.name] = name
        container[Columns.summary] = summary
        container[Columns.order] = order
        container[Columns.format] = format.rawValue
        container[Columns.sourceType] = sourceType.rawValue
        container[Columns.path] = path
        container[Columns.remoteURL] = remoteURL
        container[Columns.enabled] = enabled
        container[Columns.lastUpdated] = lastUpdated
    }

    override public func didInsert(_ inserted: InsertionSuccess) {
        super.didInsert(inserted)
        id = inserted.rowID
    }
}

public extension AdBlockModule {
    func fileURL() -> URL {
        FilePath.sharedDirectory.appendingPathComponent(path)
    }

    func readContentAsync() async throws -> String {
        let url = fileURL()
        return try await BlockingIO.run {
            try String(contentsOf: url, encoding: .utf8)
        }
    }

    func writeContentAsync(_ content: String) async throws {
        let url = fileURL()
        try await BlockingIO.run {
            try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            try content.write(to: url, atomically: true, encoding: .utf8)
        }
    }

    func parseContentAsync() async throws -> ParsedAdBlockModule {
        let content = try await readContentAsync()
        let fileName = remoteURL.flatMap { URL(string: $0)?.lastPathComponent } ?? URL(fileURLWithPath: path).lastPathComponent
        return AdBlockModuleParser.parse(content: content, format: format, fileName: fileName)
    }
}
