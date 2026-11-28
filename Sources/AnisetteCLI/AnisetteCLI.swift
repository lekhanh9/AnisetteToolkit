import Foundation
import Darwin
import AnisetteToolkit

@main
struct AnisetteCLI {
    static func main() async {
        let args = Array(CommandLine.arguments.dropFirst())
        if args.isEmpty || args.contains("-h") || args.contains("--help") || args.contains("help") {
            printUsage()
            return
        }

        let cmd = args[0]
        let subArgs = Array(args.dropFirst())

        do {
            switch cmd {
            case "identity":
                try runIdentity(args: subArgs)
            case "headers":
                try await runHeaders(args: subArgs)
            case "provision":
                try await runProvision(args: subArgs)
            case "serve":
                try await runServe(args: subArgs)
            default:
                fputs("Unknown command: \(cmd)\n", stderr)
                printUsage()
                exit(1)
            }
        } catch {
            fputs("Error: \(error.localizedDescription)\n", stderr)
            exit(1)
        }
    }

    private static func printUsage() {
        print("""
        anisette-cli - AnisetteToolkit CLI

        Usage:
          anisette-cli <command> [options]

        Commands:
          identity     Detect and print device identity metadata
          headers      Initialize Unicorn ARM64 TCI and generate Anisette headers
          provision    Provision machine with Apple GrandSlam (writes adi.pb)
          serve        Start local HTTP Anisette server

        Options:
          --dir <path>           Storage directory (adi.pb + device_id.txt)
          --bins <path>          Binaries cache directory (adid, akd)
          --client-info <str>    Override X-MMe-Client-Info
          --user-agent <str>     Override User-Agent
          --host <ip>            Server bind host (default: 127.0.0.1)
          --port <port>          Server bind port (default: 6969)
          --force                Force re-provisioning
          --json                 Output JSON
          --verbose              Enable CoreADI / Unicorn logging
        """)
    }

    private struct Options {
        var dir: URL?
        var bins: URL?
        var clientInfo: String?
        var userAgent: String?
        var host: String = "127.0.0.1"
        var port: UInt16 = 6969
        var force: Bool = false
        var json: Bool = false
        var verbose: Bool = false

        static func parse(_ args: [String]) -> Options {
            var opts = Options()
            var i = 0
            while i < args.count {
                switch args[i] {
                case "--dir":
                    if i + 1 < args.count { i += 1; opts.dir = URL(fileURLWithPath: args[i], isDirectory: true) }
                case "--bins":
                    if i + 1 < args.count { i += 1; opts.bins = URL(fileURLWithPath: args[i], isDirectory: true) }
                case "--client-info":
                    if i + 1 < args.count { i += 1; opts.clientInfo = args[i] }
                case "--user-agent":
                    if i + 1 < args.count { i += 1; opts.userAgent = args[i] }
                case "--host":
                    if i + 1 < args.count { i += 1; opts.host = args[i] }
                case "--port":
                    if i + 1 < args.count { i += 1; opts.port = UInt16(args[i]) ?? 6969 }
                case "--force":
                    opts.force = true
                case "--json":
                    opts.json = true
                case "--verbose", "-v":
                    opts.verbose = true
                default:
                    break
                }
                i += 1
            }
            return opts
        }
    }

    private static func makeClient(opts: Options) -> AnisetteClient {
        AnisetteClient.setLogging(opts.verbose)
        let storageDir = opts.dir ?? AnisetteClientConfig.defaultStorageDirectory()
        let binsDir = opts.bins ?? storageDir.appendingPathComponent("bins", isDirectory: true)

        #if os(macOS)
        let defaultCI: String? = opts.clientInfo ?? AnisetteClientConfig.defaultIOSClientInfo
        let defaultUA: String? = opts.userAgent ?? AnisetteClientConfig.defaultIOSUserAgent
        #else
        let defaultCI: String? = opts.clientInfo
        let defaultUA: String? = opts.userAgent
        #endif

        let config = AnisetteClientConfig(
            binariesDirectory: binsDir,
            storageDirectory: storageDir,
            clientInfo: defaultCI,
            userAgent: defaultUA
        )
        return AnisetteClient(config: config)
    }

    private static func bootClient(_ client: AnisetteClient) async throws {
        let binsDir = client.config.binariesDirectory
        let source: AnisetteBinarySource = AnisetteBinaryManager.areBinariesReady(in: binsDir)
            ? .localDirectory(binsDir)
            : .appleOfficialIPSW()
        try await client.prepareAndInitialize(from: source)
    }

    private static func runIdentity(args: [String]) throws {
        let opts = Options.parse(args)
        let storageDir = opts.dir ?? AnisetteClientConfig.defaultStorageDirectory()
        let id = AnisetteDeviceIdentity.current(storageDirectory: storageDir)
        let dict: [String: String] = [
            "model": id.model,
            "osName": id.osName,
            "osVersion": id.osVersion,
            "buildVersion": id.buildVersion,
            "darwinVersion": id.darwinVersion,
            "cfNetworkVersion": id.cfNetworkVersion,
            "deviceID": id.deviceID,
            "localUserID": id.localUserID,
            "clientInfo": id.clientInfo,
            "userAgent": id.userAgent,
            "locale": id.locale,
            "timeZone": id.timeZone
        ]
        if opts.json {
            let data = try JSONSerialization.data(withJSONObject: dict, options: [.prettyPrinted, .sortedKeys])
            print(String(decoding: data, as: UTF8.self))
        } else {
            for (k, v) in dict.sorted(by: { $0.key < $1.key }) {
                print("\(k): \(v)")
            }
        }
    }

    private static func runHeaders(args: [String]) async throws {
        let opts = Options.parse(args)
        let start = Date()
        let client = makeClient(opts: opts)
        try await bootClient(client)
        let data = try await client.getAnisetteData(dsid: 0, autoProvision: true)
        let elapsed = Date().timeIntervalSince(start)

        if opts.json {
            var payload = data.httpHeaders
            payload["_elapsed_seconds"] = String(format: "%.3f", elapsed)
            let jsonData = try JSONSerialization.data(withJSONObject: payload, options: [.prettyPrinted, .sortedKeys])
            print(String(decoding: jsonData, as: UTF8.self))
        } else {
            for (k, v) in data.httpHeaders.sorted(by: { $0.key < $1.key }) {
                print("\(k): \(v)")
            }
            print(String(format: "elapsed: %.3fs", elapsed))
        }
    }

    private static func runProvision(args: [String]) async throws {
        let opts = Options.parse(args)
        let start = Date()
        let client = makeClient(opts: opts)
        try await bootClient(client)
        try await client.provision(dsid: 0, force: opts.force)
        let elapsed = Date().timeIntervalSince(start)
        print(String(format: "Provisioned adi.pb in %.3fs (dir: %@)", elapsed, client.config.storageDirectory.path))
    }

    private static func runServe(args: [String]) async throws {
        let opts = Options.parse(args)
        let client = makeClient(opts: opts)
        try await bootClient(client)
        let server = AnisetteLocalServer(client: client, host: opts.host, port: opts.port)
        try server.start()
        print("AnisetteLocalServer listening on http://\(opts.host):\(opts.port)")
        while server.isRunning {
            try await Task.sleep(nanoseconds: 1_000_000_000)
        }
    }
}
