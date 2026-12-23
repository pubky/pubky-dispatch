// The Swift host's checks of restoring the signer from its backup.
import Foundation
import PubkyDispatchSigner

private let backupPath = "/priv/pubky-dispatch/v1/signer-backup.json"

/// The refusal `call` answers, or nil when it isn't refused.
private func refusal(_ call: () async throws -> Void) async -> RefusalKind? {
    do {
        try await call()
        return nil
    } catch SignerFfiError.Refused(let kind, _, _, _, _, _, _, _, _, _, _, _, _) {
        return kind
    } catch {
        return nil
    }
}

/// Whether `old`'s next change finds the version naming `signing`, and `old` stops signing.
private func stopped(_ old: Signer, _ signing: Signer) async throws -> Bool {
    let install = try signing.installId()
    var named: Data?
    do {
        _ = try await old.setRecordMaxAge(seconds: 3_600)
    } catch SignerFfiError.NotNamed(let other) {
        named = other
    }
    let status = try old.status()
    return named == install && status == .managedBy(install: install)
}

/// Check the restore on a new store, in place, and its refusals (Dispatch spec 12.8).
func checkRestore() async {
    var completed = 0
    func verify(_ condition: Bool, _ what: String) {
        check(condition, what)
        completed += 1
    }

    let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    do {
        try registerSampleProtocol()
        let dirs = ["first", "second", "empty"].map { root.appendingPathComponent($0) }
        for dir in dirs {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true,
                                                    attributes: [.posixPermissions: 0o700])
        }
        defer { try? FileManager.default.removeItem(at: root) }
        let (first, second, empty) = (dirs[0], dirs[1], dirs[2])
        let vault = MemoryVault()
        vault.importSeed()
        try await step("restore: on a new store, in place, and refused") {
            let home = MemoryHomeserver()
            let service = try FixtureService(seed: seed(), homeserver: home)
            let old = try await service.createSigner(vault: vault, store: FileStore(first),
                                                     origin: "https://dispatch.example")
            try await old.resume()
            let appId = try await old.fixtureApproveSampleApp()
            let restored = try await service.restoreSigner(vault: vault, store: FileStore(second),
                                                           confirmation: .shownAndConfirmed)
            verify(try restored.status() == .signing, "the restored install signs")
            let (restoredInstall, firstInstall) = (try restored.installId(), try old.installId())
            verify(restoredInstall != firstInstall, "with a signer ID of its own")
            let apps = try await restored.apps()
            verify(apps.count == 1 && apps[0].appId == appId, "the backup's app is restored")
            verify(try await stopped(old, restored), "the old install stops signing")

            let taken = try await old.restore(confirmation: .shownAndConfirmed)
            let theirs = try await restored.identityDoc()
            let oldStatus = try old.status()
            verify(taken.version > (theirs?.version ?? .max) && oldStatus == .signing,
                   "the old install takes over in place")
            let oldInstall = try old.installId()
            verify(oldInstall != firstInstall && oldInstall != restoredInstall, "under a new signer ID")
            verify(try await stopped(restored, old), "the restored install stops signing")

            try await home.delete(path: backupPath)
            let noBackup = await refusal { _ = try await restored.restore(confirmation: .shownAndConfirmed) }
            verify(noBackup == .noBackup, "an in-place restore without a backup is refused")
            if case .managedBy = try restored.status() {
                verify(true, "and changes nothing")
            } else {
                check(false, "the refused restore changed the status")
            }
            try await signerEnd(restored)
            try await signerEnd(old)

            let setUp = await refusal {
                _ = try await service.restoreSigner(vault: vault, store: FileStore(first),
                                                    confirmation: .shownAndConfirmed)
            }
            verify(setUp == .alreadySetUp, "a store set up already is refused")
            let notSetUp = await refusal {
                _ = try await service.restoreSignerOverUnusable(vault: vault, store: FileStore(empty),
                                                                confirmation: .shownAndConfirmed)
            }
            verify(notSetUp == .notSetUp, "restoring over the records of an empty store is refused")
            let reopened = try await service.openSigner(vault: vault, store: FileStore(first))
            verify(try reopened.status() == .signing, "the refused store still opens and signs")
            try await signerEnd(reopened)

            // With the backup gone, the key alone goes on, and the app no copy of whose
            // certificate is found is cut off.
            let own = try await service.restoreOwn(vault: vault, store: FileStore(empty),
                                                   signerId: oldInstall, confirmation: .byOwnAction)
            let ownInstall = try own.signer.installId()
            verify(try own.signer.status() == .signing && ownInstall != oldInstall,
                   "the app goes on by itself while its own install is named")
            verify(own.cutOff == [appId] && !own.recordsReplaced, "and learns which app must connect again")
            try await signerEnd(own.signer)
            var named: Data?
            do {
                _ = try await service.restoreOwn(vault: vault, store: FileStore(first),
                                                 signerId: oldInstall, confirmation: .byOwnAction)
            } catch SignerFfiError.NotNamed(let install) {
                named = install
            }
            verify(named == ownInstall, "another install keeps the role")
            let takenOver = try await service.takeOverSigning(vault: vault, store: FileStore(first),
                                                              confirmation: .byOwnAction)
            verify(try takenOver.signer.status() == .signing, "until the user takes over")
            try await signerEnd(takenOver.signer)
        }
        check(completed == 16, "every restore check ran")
    } catch {
        check(false, "unexpected signer restore failure")
    }
}
