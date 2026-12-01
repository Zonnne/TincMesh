import UIKit

/// Version, source code and license information.
///
/// TincMesh is distributed under the GNU GPL v2 or later, so the app points to
/// the exact source of the running version (the `v<version>` tag) and shows the
/// full license text, which is bundled as `LICENSE`.
final class AboutViewController: StaticTableViewController {
    static let repositoryURL = URL(string: "https://github.com/Zonnne/TincMesh")!

    private var version: String {
        Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "?"
    }

    private var build: String {
        Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "?"
    }

    override init() {
        super.init()
        title = "About TincMesh"
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        navigationItem.largeTitleDisplayMode = .never
        let sourceURL = Self.repositoryURL.appendingPathComponent("tree/v\(version)")

        sections = [
            Section(rows: [
                Row("Version", .value("\(version) (\(build))", copyable: true)),
                Row("tinc", .value("1.1pre18")),
            ]),
            Section(footer: """
                TincMesh is free software: you can redistribute it and/or modify it under the terms of the \
                GNU General Public License as published by the Free Software Foundation, either version 2 \
                of the License, or (at your option) any later version. It comes with ABSOLUTELY NO WARRANTY.
                """, rows: [
                Row("Source Code", .navigation("GitHub"), image: UIImage(systemName: "chevron.left.forwardslash.chevron.right")) {
                    UIApplication.shared.open(sourceURL)
                },
                Row("License", .navigation("GPL-2.0+"), image: UIImage(systemName: "doc.text")) { [weak self] in
                    self?.navigationController?.pushViewController(LicenseTextViewController(), animated: true)
                },
                Row("Privacy Policy", .navigation(nil), image: UIImage(systemName: "hand.raised")) {
                    UIApplication.shared.open(Self.repositoryURL.appendingPathComponent("blob/main/PRIVACY.md"))
                },
                Row("Report a Problem", .navigation(nil), image: UIImage(systemName: "exclamationmark.bubble")) {
                    UIApplication.shared.open(Self.repositoryURL.appendingPathComponent("issues"))
                },
            ]),
            Section("Acknowledgements", footer: """
                tinc © 1998–2021 Ivo Timmermans, Guus Sliepen and others, GPL-2.0-or-later.
                Ed25519 implementation by Orson Peters (orlp/ed25519), zlib license.
                ChaCha20 by D. J. Bernstein and Poly1305 by Andrew Moon, public domain.
                """, rows: [
                Row("tinc", .navigation("tinc-vpn.org")) {
                    UIApplication.shared.open(URL(string: "https://www.tinc-vpn.org")!)
                },
            ]),
        ]
    }
}

/// Shows the bundled GPL text.
final class LicenseTextViewController: UIViewController {
    override func viewDidLoad() {
        super.viewDidLoad()
        title = "License"
        navigationItem.largeTitleDisplayMode = .never
        view.backgroundColor = .systemBackground

        let textView = UITextView()
        textView.isEditable = false
        textView.font = .monospaced(.caption1)
        textView.adjustsFontForContentSizeCategory = true
        textView.textContainerInset = UIEdgeInsets(top: 16, left: 12, bottom: 16, right: 12)
        textView.text = Bundle.main.url(forResource: "LICENSE", withExtension: nil)
            .flatMap { try? String(contentsOf: $0, encoding: .utf8) }
            ?? "GNU General Public License, version 2 or later.\nhttps://www.gnu.org/licenses/old-licenses/gpl-2.0.html"
        textView.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(textView)
        NSLayoutConstraint.activate([
            textView.topAnchor.constraint(equalTo: view.topAnchor),
            textView.bottomAnchor.constraint(equalTo: view.bottomAnchor),
            textView.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            textView.trailingAnchor.constraint(equalTo: view.trailingAnchor),
        ])
    }
}
