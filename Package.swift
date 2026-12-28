// swift-tools-version: 6.2.3
import PackageDescription

let package = Package(
    name: "swift-mls",
    // macOS 15 / iOS 18, and the tvOS and watchOS releases of the same year.
    // This comes from swift-secret-bytes 0.5.0.
    platforms: [.macOS(.v15), .iOS(.v18), .tvOS(.v18), .watchOS(.v11)],
    products: [
        .library(name: "MLSCodec", targets: ["MLSCodec"]),
        .library(name: "MLSCrypto", targets: ["MLSCrypto"]),
        .library(name: "MLSTreeMath", targets: ["MLSTreeMath"]),
        .library(name: "MLSKeySchedule", targets: ["MLSKeySchedule"]),
        .library(name: "MLSExtensions", targets: ["MLSExtensions"]),
        .library(name: "MLSFraming", targets: ["MLSFraming"]),
        .library(name: "MLSTreeKEM", targets: ["MLSTreeKEM"]),
        .library(name: "MLSProfileRFC9420", targets: ["MLSProfileRFC9420"]),
        .library(name: "MLSCombiner", targets: ["MLSCombiner"]),
        .library(name: "MLSProfileSlim", targets: ["MLSProfileSlim"]),
    ],
    dependencies: [
        .package(url: "https://github.com/apple/swift-crypto.git", from: "5.0.0"),
        // Zeroizing storage for held secrets.
        // 0.5.0 is its first release on swift-crypto 5.
        .package(
            url: "https://github.com/germ-network/swift-secret-bytes.git",
            from: "0.5.0"),
        // Interop-harness only — never a dependency of any library product
        // (grpc-swift 2 requires macOS 15+; the executable target below is
        // the sole consumer). Pinned major versions keep the checked-in
        // generated stubs valid.
        .package(url: "https://github.com/grpc/grpc-swift-2.git", from: "2.0.0"),
        .package(url: "https://github.com/grpc/grpc-swift-protobuf.git", from: "2.0.0"),
        .package(url: "https://github.com/grpc/grpc-swift-nio-transport.git", from: "2.0.0"),
        .package(url: "https://github.com/apple/swift-protobuf.git", from: "1.28.0"),
    ],
    targets: [
        .target(name: "MLSCodec"),
        .testTarget(name: "MLSCodecTests", dependencies: ["MLSCodec", "MLSVectorSupport"]),

        .target(
            name: "MLSCrypto",
            dependencies: [
                "MLSCodec",
                .product(name: "Crypto", package: "swift-crypto"),
                .product(name: "SecretBytes", package: "swift-secret-bytes"),
            ]
        ),
        .target(name: "MLSTreeMath", dependencies: ["MLSCodec"]),
        .target(
            // Shared public types across several profiles:
            // * RFC 9420 wire vocabulary that is (so far) used unchanged
            //   (GroupContext, Capabilities, proposal bodies unchanged in
            //   draft-robert-mls-slim-01)
            // * framed content both RFC 9420 and SlimMLS profiles use,
            //   generic over the profile
            // * shared WireError and GroupError
            // * per-group state value types (Membership, EpochSecrets,
            //   RetentionPolicy)
            // * commit inputs and outcomes both profiles share
            //   (CommitRandomness, CommitEffects, CommitRejection)
            // No library product: each profile re-exports what it uses under
            // its own namespace via typealias.
            name: "MLSVocabulary",
            dependencies: [
                "MLSCodec", "MLSCrypto", "MLSFraming", "MLSTreeMath", "MLSExtensions",
                "MLSKeySchedule",
                .product(name: "SecretBytes", package: "swift-secret-bytes"),
            ]
        ),
        .target(
            // RFC 9420 §9's deletion-schedule secret tree, as a primitive
            // (ConsumingSecretTree + splitTreeNode).
            // This is shared by two trees: the message secret tree in MLSGroupEngine
            // and the exporter tree in MLSExtensions.
            name: "MLSSecretTree",
            dependencies: [
                "MLSCodec", "MLSCrypto", "MLSTreeMath",
                .product(name: "SecretBytes", package: "swift-secret-bytes"),
            ]
        ),
        .target(
            // RFC 9420 §8–9's key schedule.
            name: "MLSKeySchedule",
            dependencies: [
                "MLSCodec", "MLSCrypto",
                .product(name: "SecretBytes", package: "swift-secret-bytes"),
            ]
        ),
        .target(
            // Components from the Safe Extensions draft (draft-ietf-mls-extensions):
            // Exporter Tree, ComponentID, application-PSK derivation,
            // AppDataDictionary, AppDataUpdate.
            name: "MLSExtensions",
            dependencies: [
                "MLSCodec", "MLSCrypto", "MLSTreeMath", "MLSSecretTree",
                .product(name: "SecretBytes", package: "swift-secret-bytes"),
            ]
        ),
        .target(
            name: "MLSFraming",
            dependencies: ["MLSCodec", "MLSCrypto", "MLSTreeMath"]
        ),
        .target(
            name: "MLSTreeKEM",
            dependencies: [
                "MLSCodec", "MLSCrypto", "MLSTreeMath",
                .product(name: "SecretBytes", package: "swift-secret-bytes"),
            ]
        ),
        .target(
            // The shared group rules, written once over the
            // GroupProjection protocol:
            // * proposal-list validation and application
            // * commit construction and processing
            // * joining
            // * private message protection
            // * snapshot and handshake archives
            name: "MLSGroupEngine",
            dependencies: [
                "MLSCodec", "MLSCrypto", "MLSTreeMath", "MLSFraming", "MLSTreeKEM",
                "MLSExtensions", "MLSVocabulary", "MLSKeySchedule", "MLSSecretTree",
                .product(name: "SecretBytes", package: "swift-secret-bytes"),
            ]
        ),
        .target(
            // The RFC 9420 profile: its wire structures and codecs, and
            // `MLS.RFC9420.Group`. The wire types are independent of how
            // secrets are derived; the group is not. A group is the
            // composed protocol, and running the key schedule is what
            // "processing a commit" or "joining via Welcome" means. One
            // target per profile puts that composition here, so this
            // target depends on MLSKeySchedule and MLSGroupEngine.
            name: "MLSProfileRFC9420",
            dependencies: [
                "MLSCodec", "MLSCrypto", "MLSTreeMath", "MLSFraming", "MLSTreeKEM",
                "MLSKeySchedule", "MLSExtensions", "MLSSecretTree", "MLSVocabulary",
                "MLSGroupEngine",
                .product(name: "SecretBytes", package: "swift-secret-bytes"),
            ]
        ),
        .target(
            // SlimMLS (draft-robert-mls-slim, tracking -01). Never depends on
            // MLSProfileRFC9420: the Slim profile shares RFC 9420 vocabulary
            // only through components below both profiles (among them
            // MLSFraming, MLSVocabulary and MLSExtensions), its tree hashes run
            // through the shared MLSTreeKEM with reference-valued node slots,
            // and its group mechanism is the package-only MLSGroupEngine over
            // a Slim projection. A library product that tracks the draft: no
            // wire or state stability across draft revisions.
            name: "MLSProfileSlim",
            dependencies: [
                "MLSCodec", "MLSCrypto", "MLSFraming", "MLSVocabulary", "MLSExtensions",
                "MLSTreeKEM", "MLSTreeMath", "MLSGroupEngine", "MLSKeySchedule",
                .product(name: "SecretBytes", package: "swift-secret-bytes"),
            ]
        ),
        .target(
            // A hybrid scheme as defined in draft-ietf-mls-combiner-02,
            // which sits on top of RFC 9420 and runs two groups in a hybrid
            // classical / PQ config.
            name: "MLSCombiner",
            dependencies: [
                "MLSProfileRFC9420", "MLSExtensions", "MLSCodec", "MLSCrypto",
                "MLSTreeMath", "MLSFraming",
                .product(name: "SecretBytes", package: "swift-secret-bytes"),
            ]
        ),
        .target(
            name: "MLSVectorSupport",
            dependencies: [],
            path: "Tests/MLSVectorSupport",
            exclude: ["Vectors"],
            resources: [.copy("Vectors")]
        ),
        .testTarget(
            name: "MLSCryptoTests",
            dependencies: [
                "MLSCrypto", "MLSVectorSupport",
                .product(name: "SecretBytes", package: "swift-secret-bytes"),
            ]
        ),
        .testTarget(
            name: "MLSTreeMathTests",
            dependencies: ["MLSTreeMath", "MLSVectorSupport"]
        ),
        .testTarget(
            name: "MLSKeySchedTests",
            dependencies: [
                "MLSKeySchedule", "MLSCrypto", "MLSVectorSupport",
                .product(name: "SecretBytes", package: "swift-secret-bytes"),
            ]
        ),
        .testTarget(
            name: "MLSSecretTreeTests",
            dependencies: [
                "MLSSecretTree", "MLSKeySchedule", "MLSCrypto", "MLSVectorSupport",
                .product(name: "SecretBytes", package: "swift-secret-bytes"),
            ]
        ),
        .testTarget(
            name: "MLSExtensionsTests",
            dependencies: [
                // MLSKeySchedule for `fromEpochSecret` (the exporter root); the
                // substrate itself does not need it.
                "MLSExtensions", "MLSKeySchedule", "MLSCrypto",
                .product(name: "SecretBytes", package: "swift-secret-bytes"),
            ]
        ),
        .testTarget(
            // Tests framing in isolation without RFC 9420's concrete types.
            name: "MLSFramingTests",
            dependencies: ["MLSFraming", "MLSCrypto", "MLSVectorSupport"]
        ),
        .testTarget(
            // Tests TreeKEM in isolation from the RFC 9420 profile and
            // MLSKeySchedule.
            // The official tree vectors
            // (tree-validation.json, tree-operations.json, treekem.json)
            // need a ratchet_tree *decoder*, and a LeafNode has no length
            // prefix on the wire so it can't be skipped without parsing --
            // that decoder is profile policy, so those vectors run in
            // MLSProfileRFC9420Tests instead. What runs here is everything
            // provable against synthetic leaf payloads: resolution,
            // filtered direct path, tree-hash input assembly, the
            // path-secret chain, and the structural mutation tests that
            // need no wire format at all.
            name: "MLSTreeKEMTests",
            dependencies: [
                "MLSTreeKEM", "MLSCrypto", "MLSTreeMath", "MLSVectorSupport",
                .product(name: "SecretBytes", package: "swift-secret-bytes"),
            ]
        ),
        .testTarget(
            name: "MLSProfileRFC9420Tests",
            dependencies: [
                "MLSProfileRFC9420", "MLSFraming", "MLSCrypto", "MLSKeySchedule", "MLSTreeKEM",
                "MLSExtensions", "MLSSecretTree", "MLSVocabulary", "MLSVectorSupport",
                .product(name: "SecretBytes", package: "swift-secret-bytes"),
            ]
        ),
        .testTarget(
            name: "MLSGroupEngineTests",
            dependencies: [
                "MLSGroupEngine", "MLSCodec", "MLSCrypto", "MLSTreeMath", "MLSFraming",
                "MLSTreeKEM", "MLSExtensions", "MLSVocabulary", "MLSKeySchedule",
                "MLSSecretTree",
                .product(name: "SecretBytes", package: "swift-secret-bytes"),
            ]
        ),
        .testTarget(
            // Must not link MLSProfileRFC9420, to prove independence from
            // the peer profile.
            name: "MLSProfileSlimTests",
            dependencies: [
                "MLSProfileSlim", "MLSCodec", "MLSCrypto", "MLSFraming", "MLSVocabulary",
                "MLSExtensions", "MLSTreeKEM", "MLSTreeMath", "MLSGroupEngine",
                "MLSKeySchedule", "MLSVectorSupport",
                .product(name: "SecretBytes", package: "swift-secret-bytes"),
            ]
        ),
        .testTarget(
            // This links both RFC 9420 and Slim profiles to check the
            // framing code they share against each of the profile types.
            name: "MLSProfileFramingTests",
            dependencies: [
                "MLSProfileRFC9420", "MLSProfileSlim", "MLSCodec", "MLSFraming",
                "MLSTreeMath", "MLSVocabulary",
            ]
        ),
        .testTarget(
            name: "MLSCombinerTests",
            dependencies: [
                "MLSCombiner", "MLSProfileRFC9420", "MLSExtensions", "MLSCrypto",
                "MLSCodec", "MLSTreeKEM", "MLSFraming",
                .product(name: "SecretBytes", package: "swift-secret-bytes"),
            ]
        ),
        .executableTarget(
            name: "mls-interop-server",
            dependencies: [
                "MLSProfileRFC9420", "MLSCrypto", "MLSKeySchedule", "MLSTreeKEM",
                "MLSFraming", "MLSCodec", "MLSTreeMath",
                .product(name: "SecretBytes", package: "swift-secret-bytes"),
                .product(
                    name: "GRPCCore", package: "grpc-swift-2",
                    condition: .when(platforms: [.macOS, .linux])),
                .product(
                    name: "GRPCProtobuf", package: "grpc-swift-protobuf",
                    condition: .when(platforms: [.macOS, .linux])),
                .product(
                    name: "GRPCNIOTransportHTTP2Posix",
                    package: "grpc-swift-nio-transport",
                    condition: .when(platforms: [.macOS, .linux])),
                .product(
                    name: "SwiftProtobuf", package: "swift-protobuf",
                    condition: .when(platforms: [.macOS, .linux])),
            ],
            exclude: ["Generated/README.md", "Generated/.swift-format-ignore"]
        ),
    ],
    swiftLanguageModes: [.v6]
)

if Context.environment["MLS_VERIFY_SIL"] != nil {
    for target in package.targets {
        target.swiftSettings =
            (target.swiftSettings ?? []) + [.unsafeFlags(["-Xfrontend", "-sil-verify-all"])]
    }
}
