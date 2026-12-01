#if DEBUG
import UIKit

/// Debug-only demo mesh for App Store screenshots (scripts/capture-screenshots.sh).
///
/// Launch arguments:
///   -demoMesh             replace all networks with a demo network and fake a connected tunnel
///   -openNode <name>      push that device's details
///   -openSettings         push the network settings
///   -openRules            push Settings → Rules
///   -openInvite           show an invitation QR code
///
/// The tunnel can't run in the Simulator, so TunnelController reports
/// "connected" and answers status requests with `DemoMode.status`.
/// Addresses come from the documentation ranges (RFC 5737).
enum DemoMode {
    static let isEnabled = ProcessInfo.processInfo.arguments.contains("-demoMesh")
    static let networkName = "home"
    private static let myName = "iphone"

    private static func argument(after flag: String) -> String? {
        let args = ProcessInfo.processInfo.arguments
        guard let i = args.firstIndex(of: flag), i + 1 < args.count else { return nil }
        return args[i + 1]
    }

    private static func has(_ flag: String) -> Bool {
        ProcessInfo.processInfo.arguments.contains(flag)
    }

    // MARK: - Peers

    private struct Peer {
        let name: String
        let vpn: String
        var extraSubnets: [String] = []
        var endpoint: String?
        var path: Path
        var rttMs: Double?
        var mtu = 1451
        var traffic: (inMB: Double, outMB: Double) = (0, 0)

        enum Path { case direct, relayed(String), tcp(String), offline }
    }

    private static let peers: [Peer] = [
        Peer(name: "nyc", vpn: "10.20.0.1", extraSubnets: ["0.0.0.0/0"], endpoint: "203.0.113.10",
             path: .direct, rttMs: 71.8, traffic: (412.6, 38.9)),
        Peer(name: "tokyo", vpn: "10.20.0.3", endpoint: "198.51.100.24",
             path: .direct, rttMs: 36.4, traffic: (128.3, 12.1)),
        Peer(name: "nas", vpn: "10.20.0.5", extraSubnets: ["192.168.1.0/24"], endpoint: "192.168.1.20",
             path: .direct, rttMs: 3.2, traffic: (2_310.4, 96.7)),
        Peer(name: "macbook", vpn: "10.20.0.4", path: .relayed("nyc"), traffic: (54.0, 21.5)),
        Peer(name: "ipad", vpn: "10.20.0.6", path: .tcp("nyc"), traffic: (3.4, 1.2)),
        Peer(name: "raspberrypi", vpn: "10.20.0.7", path: .offline),
    ]

    // MARK: - Setup

    /// Call before the first screen loads.
    static func install() {
        guard isEnabled else { return }
        let fm = FileManager.default
        try? fm.removeItem(at: AppGroup.networksURL)

        let store = NetworkStore.shared
        guard let address = IPAddressRange("10.20.0.2/24"),
              let network = try? store.create(.init(netname: networkName, nodeName: myName, address: address,
                                                     publicAddress: nil, port: nil, connectTo: ["nyc", "tokyo"])) else {
            NSLog("TincMesh demo: could not create the demo network")
            return
        }
        for peer in peers {
            var host = TincConfigFile()
            if let endpoint = peer.endpoint { host.append("Address", endpoint) }
            host.append("Subnet", peer.vpn)
            peer.extraSubnets.forEach { host.append("Subnet", $0) }
            host.append("Ed25519PublicKey", fakeKey(seed: peer.name))
            try? network.saveHost(peer.name, host)
        }

        var settings = network.loadSettings()
        settings.dnsServers = ["10.20.0.1"]
        settings.searchDomains = ["home.arpa"]
        settings.useExitNode = false
        settings.rulesEnabled = true
        try? network.saveSettings(settings)
        try? rules.write(to: network.rulesURL, atomically: true, encoding: .utf8)

        store.activeNetwork = network
    }

    /// Pushes the screen asked for on the command line.
    static func openRequestedScreen(in navigation: UINavigationController) {
        guard isEnabled, let network = NetworkStore.shared.network(named: networkName) else { return }
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) {
            if let node = argument(after: "-openNode") {
                navigation.pushViewController(NodeDetailViewController(network: network, nodeName: node), animated: false)
            } else if has("-openRules") {
                navigation.pushViewController(NetworkSettingsViewController(network: network), animated: false)
                navigation.pushViewController(RulesViewController(network: network), animated: false)
            } else if has("-openSettings") {
                navigation.pushViewController(NetworkSettingsViewController(network: network), animated: false)
            } else if has("-openInvite") {
                navigation.pushViewController(NetworkSettingsViewController(network: network), animated: false)
                let url = "203.0.113.10/Kp9yRz4WqL2mXn7TfB8vHcJd3sQeA6uY0iGoPwZkMjNtVbE5"
                navigation.pushViewController(InvitationResultViewController(url: url, invitee: "macbook"), animated: false)
            }
        }
    }

    // MARK: - Fake status

    static var status: MeshStatus? {
        guard isEnabled else { return nil }
        let now = Int(Date().timeIntervalSince1970)
        func mb(_ value: Double) -> Int64 { Int64(value * 1_048_576) }

        var nodes: [[String: Any]] = [node(name: myName, myself: true, reachable: true, subnets: ["10.20.0.2"],
                                            now: now)]
        for peer in peers {
            var reachable = true, udp = false, via: String? = nil, nexthop: String? = peer.name, indirect = false
            switch peer.path {
            case .direct: udp = true
            case .relayed(let relay): via = relay; nexthop = relay; indirect = true
            case .tcp(let relay): nexthop = relay
            case .offline: reachable = false; nexthop = nil
            }
            nodes.append(node(name: peer.name, myself: false, reachable: reachable, udp: udp, via: via, nexthop: nexthop,
                              indirect: indirect, meta: ["nyc", "tokyo"].contains(peer.name),
                              address: peer.endpoint, rtt: peer.rttMs.map { Int($0 * 1000) } ?? -1,
                              mtu: reachable ? peer.mtu : 0,
                              inBytes: mb(peer.traffic.inMB), outBytes: mb(peer.traffic.outMB),
                              subnets: [peer.vpn] + peer.extraSubnets, now: now))
        }

        let json: [String: Any] = [
            "version": TincCore.version,
            "name": myName,
            "port": "0",
            "now": now,
            "nodes": nodes,
            "edges": [] as [Any],
            "connections": [
                ["name": "nyc", "hostname": "203.0.113.10 port 655", "outgoing": true, "active": true, "connecting": false],
                ["name": "tokyo", "hostname": "198.51.100.24 port 655", "outgoing": true, "active": true, "connecting": false],
            ],
            "policy": [
                "enabled": true, "rules": 6, "flows": 23, "fake_ips": 41, "dns_pending": 0,
                "dns_queries": 1_284, "dns_fake": 312, "dns_direct": 958, "dns_rejected": 14, "dns_failed": 0,
                "routed_packets": 48_211, "rejected_packets": 87,
                "groups": [["name": "streaming", "selected": "nyc"], ["name": "fastest", "selected": "tokyo"]],
            ] as [String: Any],
        ]
        guard let data = try? JSONSerialization.data(withJSONObject: json) else { return nil }
        return MeshStatus.decode(data)
    }

    private static func node(name: String, myself: Bool, reachable: Bool, udp: Bool = false, via: String? = nil,
                             nexthop: String? = nil, indirect: Bool = false, meta: Bool = false, address: String? = nil,
                             rtt: Int = -1, mtu: Int = 1451, inBytes: Int64 = 0, outBytes: Int64 = 0,
                             subnets: [String], now: Int) -> [String: Any] {
        var n: [String: Any] = [
            "name": name, "myself": myself, "reachable": reachable, "validkey": reachable, "indirect": indirect,
            "udp_confirmed": udp, "sptps": true, "meta_connection": meta, "distance": myself ? 0 : (indirect ? 2 : 1),
            "options": 0x0700000c, "compression": 0, "mtu": mtu, "minmtu": mtu, "maxmtu": mtu,
            "udp_ping_rtt": rtt, "last_state_change": now - 3_600 * 5,
            "in_packets": inBytes / 900, "in_bytes": inBytes, "out_packets": outBytes / 700, "out_bytes": outBytes,
            "subnets": subnets,
        ]
        if let via { n["via"] = via }
        if let nexthop { n["nexthop"] = nexthop }
        if let address { n["address"] = address; n["port"] = "655" }
        return n
    }

    private static func fakeKey(seed: String) -> String {
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")
        var state = UInt64(truncatingIfNeeded: seed.unicodeScalars.reduce(1469598103934665603) { ($0 ^ UInt64($1.value)) &* 1099511628211 })
        return String((0..<43).map { _ in
            state = state &* 6364136223846793005 &+ 1442695040888963407
            return alphabet[Int(state >> 58)]
        })
    }

    private static let rules = """
    # Send chosen sites through chosen tinc nodes.

    [General]
    dns-server = 1.1.1.1
    direct-dns-server = 1.1.1.1

    [Proxy Group]
    streaming = fallback, nyc, tokyo
    fastest = url-test, nyc, tokyo

    [Rule]
    DOMAIN-SUFFIX,example-video.com,streaming
    DOMAIN-SUFFIX,example-news.jp,tokyo
    DOMAIN-KEYWORD,git,fastest
    IP-CIDR,192.168.1.0/24,nas
    DOMAIN-SUFFIX,ads.example,REJECT
    FINAL,DIRECT

    """
}
#endif
