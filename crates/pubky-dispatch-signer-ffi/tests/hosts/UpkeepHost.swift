// The Swift host's checks of periodic upkeep, revocations, departures, purging and full bundles.
import Foundation
import PubkyDispatchSigner

/// Check run_due, open_attempts, revoke, complete_removals, purge_removed and serve_full_bundles.
func checkUpkeep() async {
    var completed = 0
    func verify(_ condition: Bool, _ what: String) {
        check(condition, what)
        completed += 1
    }

    let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    do {
        try registerSampleProtocol()
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false,
                                                attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: root) }
        let vault = MemoryVault()
        vault.importSeed()
        try await step("upkeep: revoke, purge, depart, full bundles and run_due") {
            let service = try FixtureService(seed: seed(), homeserver: MemoryHomeserver())
            let signer = try await service.createSignerWithJoinedApps(vault: vault,
                                                                      store: FileStore(root),
                                                                      origin: "https://dispatch.example",
                                                                      apps: 3)
            let ids = service.joinedAppIds()
            verify(ids.count == 3, "three joined apps")
            let first = ids[0], second = ids[1], third = ids[2]

            do {
                _ = try await signer.openAttempts(appId: Data(count: 15))
                check(false, "short app ID was accepted for openAttempts")
            } catch SignerFfiError.InvalidInput {
                verify(true, "short app ID is refused for openAttempts")
            }

            do {
                _ = try await signer.revoke(appId: Data(count: 15), distrustFrom: nil,
                                            confirmation: .shownAndConfirmed)
                check(false, "short app ID was accepted for revoke")
            } catch SignerFfiError.InvalidInput {
                verify(true, "short app ID is refused for revoke")
            }

            do {
                _ = try await signer.purgeRemoved(appId: Data(count: 15))
                check(false, "short app ID was accepted for purgeRemoved")
            } catch SignerFfiError.InvalidInput {
                verify(true, "short app ID is refused for purgeRemoved")
            }

            let attempts = try await signer.openAttempts(appId: first)
            verify(attempts == 0, "joined app has no open attempts")
            let removedInitial = try await signer.completeRemovals()
            verify(!removedInitial, "no removals pending initially")
            let bundlesInitial = try await signer.serveFullBundles()
            verify(bundlesInitial.isEmpty, "no full-bundle requests pending initially")
            let idle = try await signer.runDue()
            verify(String(reflecting: idle) == "RunDueView(<redacted>)" &&
                   Mirror(reflecting: idle).children.isEmpty,
                   "RunDueView description and reflection are redacted")
            verify(!idle.moreDue, "idle run_due leaves nothing due")

            do {
                _ = try await signer.purgeRemoved(appId: first)
                check(false, "listed app was purged")
            } catch SignerFfiError.Refused(let kind, _, _, _, _, _, _, _, _, _, _, _, _) {
                verify(kind == .notRemoved, "purging a listed app is refused as not removed")
            }

            try service.requestFullBundle(appId: third)
            let served = try await signer.serveFullBundles()
            verify(served == [third], "serveFullBundles answers pending request")
            let servedAgain = try await signer.serveFullBundles()
            verify(servedAgain.isEmpty, "serveFullBundles clears answered request")

            guard let before = try await signer.identityDoc() else {
                check(false, "missing doc before revoke")
                return
            }
            let earlier: UInt64 = 1_000_000
            let revoked = try await signer.revoke(appId: first, distrustFrom: earlier,
                                                  confirmation: .shownAndConfirmed)
            verify(revoked.version == before.version + 1, "revoke delivers a new version")
            let appsAfterRevoke = try await signer.apps()
            let firstView = appsAfterRevoke.first(where: { $0.appId == first })
            verify(firstView?.standing == .removed && firstView?.distrustFrom == earlier,
                   "revoked app is removed with earlier distrust_from")

            do {
                _ = try await signer.revoke(appId: first, distrustFrom: nil,
                                            confirmation: .shownAndConfirmed)
                check(false, "removed app was revoked again")
            } catch SignerFfiError.Refused(let kind, _, _, _, _, _, _, _, _, _, _, _, _) {
                verify(kind == .notListed, "revoking an already-removed app is refused as not listed")
            }

            let purged = try await signer.purgeRemoved(appId: first)
            verify(purged.version == revoked.version + 1, "purgeRemoved delivers a new version")
            let appsAfterPurge = try await signer.apps()
            verify(!appsAfterPurge.contains(where: { $0.appId == first }),
                   "purged app is no longer in apps()")

            try service.appLeave(appId: second)
            let completedDeparture = try await signer.completeRemovals()
            verify(completedDeparture, "completeRemovals finishes departure")
            let completedAgain = try await signer.completeRemovals()
            verify(!completedAgain, "completeRemovals is idle afterwards")
            let appsAfterLeave = try await signer.apps()
            let secondView = appsAfterLeave.first(where: { $0.appId == second })
            verify(secondView?.standing == .removed, "departed app is removed")

            try service.requestFullBundle(appId: third)
            let due = try await signer.runDue()
            let remainingBundles = try await signer.serveFullBundles()
            verify(!due.moreDue && remainingBundles.isEmpty, "runDue serves pending full bundle")

            try await signerEnd(signer)
        }
        check(completed == 21, "every upkeep check ran")
    } catch {
        check(false, "unexpected signer upkeep failure")
    }
}
