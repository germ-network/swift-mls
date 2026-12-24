// swift-tools-version: 6.1
// Effective minimum toolchain is Swift 6.2.3: `SignatureRole` uses
// `@nonexhaustive` (SE-0487), a compiler feature gated on the language
// version, not the tools-version declared above.
import PackageDescription

let package = Package(
    name: "swift-mls",
    // macOS 15 / iOS 18. Two floors stack here: CryptoKit's own HPKE type
    // (which `import Crypto` resolves to on Apple platforms) is
    // @available(iOS 17.0, macOS 14.0, ...) — stricter than the 10.15/13
    // annotation on swift-crypto's own HPKE source, which only applies when
    // swift-crypto compiles its own implementation (HPKE underlies
    // EncryptWithLabel, so this floor is not avoidable while every suite
    // delegates to swift-crypto's HPKE — see SwiftCryptoProvider.swift); and
    // swift-secret-bytes 0.5.0, the swift-crypto-5 release this package now
    // rides, declares iOS 18 / macOS 15. The higher floor wins.
    platforms: [.macOS(.v15), .iOS(.v18), .tvOS(.v18), .watchOS(.v11)],
    products: [
        .library(name: "MLSCodec", targets: ["MLSCodec"]),
        .library(name: "MLSCrypto", targets: ["MLSCrypto"]),
        .library(name: "MLSTreeMath", targets: ["MLSTreeMath"]),
        .library(name: "MLSKeySchedule", targets: ["MLSKeySchedule"]),
        .library(name: "MLSSecretTree", targets: ["MLSSecretTree"]),
        .library(name: "MLSExtensions", targets: ["MLSExtensions"]),
        .library(name: "MLSFraming", targets: ["MLSFraming"]),
        .library(name: "MLSTreeKEM", targets: ["MLSTreeKEM"]),
        .library(name: "MLSProfileRFC9420", targets: ["MLSProfileRFC9420"]),
        .library(name: "MLSCombiner", targets: ["MLSCombiner"]),
        .library(name: "MLSProfileSlim", targets: ["MLSProfileSlim"]),
    ],
    dependencies: [
        .package(url: "https://github.com/apple/swift-crypto.git", from: "5.0.0"),
        // Zeroizing storage for held secrets. Its floor is now iOS 18 /
        // macOS 15 (0.5.0), which this package's own floor matches; its one
        // dependency is swift-crypto, already in this tree. `from:`, not
        // `.upToNextMinor`: it is pre-1.0 and may break at a minor, but an
        // `.upToNextMinor` fence would cap the whole dependency graph below
        // its next minor; `from:` keeps the 0.5.0 floor and admits later 0.x
        // releases. 0.5.0 is its swift-crypto 5 release (tracking this
        // package's move); 0.4.0 added the SecretArchive plaintext-ingress
        // SPI the mls-rs migration needs (germ-network/swift-secret-bytes#9).
        .package(
            url: "https://github.com/germ-network/swift-secret-bytes.git",
            from: "0.5.0"),
        // Interop-harness only — never a dependency of any library product
        // (grpc-swift 2 requires macOS 15+; the executable target below is
        // the sole consumer). Pinned major versions keep the checked-in
        // generated stubs valid.
        //
        // swift-certificates is pulled in transitively by grpc-swift-nio-transport.
        // Its released line (≤1.20.0) caps swift-crypto at `..<5.0.0`, so it
        // cannot resolve against swift-crypto 5; main has widened the cap to
        // `..<6.0.0` but is unreleased. Pinned to that main commit as a root
        // constraint to override the transitive cap — replace with the released
        // version (≥ the first 1.x that permits swift-crypto 5) once it cuts.
        .package(
            url: "https://github.com/apple/swift-certificates.git",
            revision: "9ad45b63b0d6529637e61101a6ad1e41ddf7964c"),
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
            // Shared public types that more than one profile exposes:
            // * the RFC 9420 wire vocabulary that is so far used unchanged
            //   (GroupContext, Capabilities, proposal bodies unchanged in
            //   draft-robert-mls-slim-01)
            // * the framed content both RFC 9420 and SlimMLS profiles
            //   instantiate with their own Proposal and Commit
            // * the shared WireError and GroupError
            // * the per-group state value types (Membership, EpochSecrets,
            //   RetentionPolicy)
            // * the commit inputs and outcomes both profiles share
            //   (CommitRandomness, CommitEffects, CommitRejection)
            // No library product: each profile re-exports what it uses under
            // its own namespace via typealias. Depends on no profile and no
            // group engine.
            name: "MLSVocabulary",
            dependencies: [
                "MLSCodec", "MLSCrypto", "MLSFraming", "MLSTreeMath", "MLSExtensions",
                "MLSKeySchedule",
                .product(name: "SecretBytes", package: "swift-secret-bytes"),
            ]
        ),
        .target(
            // RFC 9420 §9's deletion-schedule secret tree as a generic
            // mechanism (ConsumingSecretTree + splitTreeNode). Homed below both
            // MLSKeySchedule (its message secret tree) and MLSExtensions (its
            // exporter tree), which each compose it; depends on neither.
            name: "MLSSecretTree",
            dependencies: [
                "MLSCodec", "MLSCrypto", "MLSTreeMath",
                .product(name: "SecretBytes", package: "swift-secret-bytes"),
            ]
        ),
        .target(
            name: "MLSKeySchedule",
            dependencies: [
                "MLSCodec", "MLSCrypto", "MLSTreeMath",
                .product(name: "SecretBytes", package: "swift-secret-bytes"),
            ]
        ),
        .target(
            // The Safe Extensions substrate (draft-ietf-mls-extensions):
            // Exporter Tree, ComponentID, application-PSK derivation. Composes
            // the shared MLSSecretTree mechanism but depends on NEITHER
            // MLSKeySchedule NOR any profile — the exporter tree takes the
            // epoch's exporter root as bytes, so the substrate stays cleanly
            // separable. That dependency rule is the structural proof.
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
            // Does not depend on MLSKeySchedule, and must not: the key
            // schedule is the anchor every evolution mechanism lands on,
            // and TreeKEM is one such mechanism among several a profile
            // might substitute (SlimMLS's non-tree KEM is exactly this).
            // It produces a commit_secret as `SecretBytes` -- MLS.KeySchedule
            // .advance's `commitSecret` parameter -- and consumes nothing
            // from it.
            //
            // Does not depend on MLSProfileRFC9420 either: the ratchet tree
            // stores a leaf *projection* (encryption-key slot, parent hash,
            // and the leaf's encoded bytes), not MLS.RFC9420.LeafNode
            // itself, and is generic over what a node's key slot holds. The
            // tree types are package-access: a profile specializes them.
            // See Sources/MLSTreeKEM/LeafRecord.swift.
            name: "MLSTreeKEM",
            dependencies: [
                "MLSCodec", "MLSCrypto", "MLSTreeMath",
                .product(name: "SecretBytes", package: "swift-secret-bytes"),
            ]
        ),
        .target(
            // Group mechanism shared by every profile (proposal-list
            // validation and application), written once over a
            // package GroupProjection. No library product and no public
            // API: each profile wraps it behind its own types.
            name: "MLSGroupEngine",
            dependencies: [
                "MLSCodec", "MLSCrypto", "MLSTreeMath", "MLSFraming", "MLSTreeKEM",
                "MLSExtensions", "MLSVocabulary", "MLSKeySchedule", "MLSSecretTree",
                .product(name: "SecretBytes", package: "swift-secret-bytes"),
            ]
        ),
        .target(
            // The wire structures and codecs in this target are
            // independent of how secrets are derived -- that part of the
            // original comment here still holds. `MLS.RFC9420.Group`
            // (phase 5) is the one place the independence stops: a group
            // is the composed protocol, and running the key schedule is
            // what "processing a commit" or "joining via Welcome" means.
            // This project's one-target-per-profile design puts exactly
            // this composition at the profile layer, not a new target, so
            // the dependency belongs here rather than being routed around.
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
            // only through components below both profiles (MLSFraming,
            // MLSVocabulary, MLSExtensions, MLSTreeMath), its tree hashes run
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
            // draft-ietf-mls-combiner-02's generic APQ combiner: the {classical,
            // PQ} CombinerGroup pair, the apq_psk PQ->classical binding, the
            // APQInfo GroupContext extension, AppDataUpdate epoch attestation, and
            // the §7 paired structures. An above-profile consumer -- it runs two
            // RFC 9420 Groups and layers the combiner on MLSExtensions' exporter/
            // application-PSK/AppDataUpdate substrate; it adds no crypto. Deps are
            // exactly MLSProfileRFC9420 + MLSExtensions (+ the codec, crypto,
            // secret, tree-math and framing primitives they expose), never a
            // downstream/session type -- the structural proof this stays
            // IETF-generic. The Germ private suites,
            // wire framing, 2-party rules, and session live downstream
            // (twomlspq-swift).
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
            // MLSFraming only for its SenderData/SenderDataAAD wire types
            // and senderDataKeyNonce, to check secret-tree.json's
            // `sender_data` field alongside the rest of the same vector's
            // per-leaf entries rather than fragmenting one vector's
            // coverage across two test targets. The dedicated
            // sender-data-key vector's own test lives in MLSFramingTests.
            name: "MLSKeySchedTests",
            dependencies: [
                "MLSKeySchedule", "MLSCrypto", "MLSFraming", "MLSVectorSupport",
                .product(name: "SecretBytes", package: "swift-secret-bytes"),
            ]
        ),
        .testTarget(
            name: "MLSSecretTreeTests",
            dependencies: [
                // MLSKeySchedule for the stateless `leafSecret` oracle the
                // consuming walker is differentially tested against.
                "MLSSecretTree", "MLSKeySchedule", "MLSCrypto",
                .product(name: "SecretBytes", package: "swift-secret-bytes"),
            ]
        ),
        .testTarget(
            name: "MLSExtensionsTests",
            dependencies: [
                // MLSKeySchedule for `fromEpochSecret` (the exporter root) and
                // the `leafSecret` oracle — the substrate itself needs neither.
                "MLSExtensions", "MLSKeySchedule", "MLSCrypto",
                .product(name: "SecretBytes", package: "swift-secret-bytes"),
            ]
        ),
        .testTarget(
            // Deliberately does not link MLSProfileRFC9420. Framing's
            // mechanisms (TBS/TBM assembly, tags, transcript hashes) take
            // and return Data; this target proves they work against
            // hand-assembled bytes with no profile decoder in existence,
            // which is the actual test that MLSFraming doesn't secretly
            // depend on RFC 9420's concrete types.
            name: "MLSFramingTests",
            dependencies: ["MLSFraming", "MLSCrypto", "MLSVectorSupport"]
        ),
        .testTarget(
            // Deliberately does not link MLSProfileRFC9420 or
            // MLSKeySchedule -- same mechanical-isolation argument as
            // MLSFramingTests above. The official tree vectors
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
            // Deliberately does not link any profile: a synthetic projection
            // proves the engine depends on no profile's wire types.
            name: "MLSGroupEngineTests",
            dependencies: [
                "MLSGroupEngine", "MLSCodec", "MLSCrypto", "MLSTreeMath", "MLSFraming",
                "MLSTreeKEM", "MLSExtensions", "MLSVocabulary", "MLSKeySchedule",
                "MLSSecretTree",
                .product(name: "SecretBytes", package: "swift-secret-bytes"),
            ]
        ),
        .testTarget(
            // Deliberately does not link MLSProfileRFC9420: the Slim profile
            // must stand without it, and a test target that linked it would
            // hide an accidental dependency.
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
            // framing code they share against each of the profile types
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
