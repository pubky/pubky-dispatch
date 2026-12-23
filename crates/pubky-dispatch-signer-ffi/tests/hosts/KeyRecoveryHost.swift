// The Swift host's checks of recovering with the identity key alone.
import Foundation
import PubkyDispatchSigner

private let signerBackup = "/priv/pubky-dispatch/v1/signer-backup.json"
private let service = "https://dispatch.example"

/// The refusal `call` answers, or nil when it isn't refused.
private func refusalOf(_ call: () async throws -> Void) async -> RefusalKind? {
    do {
        try await call()
        return nil
    } catch SignerFfiError.Refused(let kind, _, _, _, _, _, _, _, _, _, _, _, _) {
        return kind
    } catch {
        return nil
    }
}

/// Whether `call` is refused as invalid input.
private func invalid(_ call: () async throws -> Void) async -> Bool {
    do {
        try await call()
        return false
    } catch SignerFfiError.InvalidInput {
        return true
    } catch {
        return false
    }
}

/// Check the recovery with the key alone, on a new store and in place, its refusals, and the
/// provider loss with the key (Dispatch spec 12.6, 12.8).
func checkKeyRecovery() async {
    var completed = 0
    func verify(_ condition: Bool, _ what: String) {
        check(condition, what)
        completed += 1
    }

    let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    do {
        try registerSampleProtocol()
        let dirs = ["first", "second", "empty", "lost"].map { root.appendingPathComponent($0) }
        for dir in dirs {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true,
                                                    attributes: [.posixPermissions: 0o700])
        }
        defer { try? FileManager.default.removeItem(at: root) }
        let (first, second, empty, lost) = (dirs[0], dirs[1], dirs[2], dirs[3])
        let vault = MemoryVault()
        vault.importSeed()
        try await step("key recovery: on a new store, in place, and refused") {
            let home = MemoryHomeserver()
            let fixture = try FixtureService(seed: seed(), homeserver: home)
            let old = try await fixture.createSigner(vault: vault, store: FileStore(first), origin: service)
            try await old.resume()
            try await home.delete(path: signerBackup)
            let noBackup = await refusalOf {
                _ = try await fixture.restoreSigner(vault: vault, store: FileStore(second),
                                                    confirmation: .shownAndConfirmed)
            }
            verify(noBackup == .noBackup, "a restore without a backup is refused")

            let recovery = try await fixture.surveyKeyRecoveryNew(vault: vault, store: FileStore(second),
                                                                  origin: nil)
            let shown = try recovery.survey()
            let oldInstall = try old.installId()
            verify(shown.origin == service && !shown.originSupplied && shown.signer == oldInstall,
                   "the survey shows the service and its signer")
            verify(shown.backup == .missing && shown.kind == .atService, "with no backup, at the service")
            let short = await invalid {
                _ = try await recovery.recover(dropped: [Data(count: 15)], confirmation: .shownAndConfirmed)
            }
            verify(short, "an App ID that isn't 16 bytes is refused")
            let recovered = try await recovery.recover(dropped: [], confirmation: .shownAndConfirmed)
            verify(try recovered.status() == .signing, "the recovered install signs")
            let used = await invalid { _ = try recovery.survey() }
            verify(used, "the survey is used once")

            try await home.delete(path: signerBackup)
            let taken = try await old.surveyKeyRecovery().recover(dropped: [], confirmation: .shownAndConfirmed)
            let oldStatus = try old.status()
            verify(taken.version > shown.version && oldStatus == .signing, "the old install recovers in place")
            let pending = try await old.pendingKeyRecovery()
            verify(pending == nil, "with no recovery left pending")
            let noPending = await refusalOf { try await old.cancelKeyRecovery(confirmation: .shownAndConfirmed) }
            verify(noPending == .noPendingKeyRecovery, "a cancel with none pending is refused")
            try await signerEnd(recovered)
            try await signerEnd(old)

            let setUp = await refusalOf {
                _ = try await fixture.surveyKeyRecoveryNew(vault: vault, store: FileStore(first), origin: nil)
            }
            verify(setUp == .alreadySetUp, "a survey of a store set up already is refused")
            let notSetUp = await refusalOf {
                _ = try await fixture.surveyKeyRecoveryNew(vault: vault, store: FileStore(empty), origin: nil)
                    .recoverOverUnusable(dropped: [], confirmation: .shownAndConfirmed)
            }
            verify(notSetUp == .notSetUp, "a recovery over the records of an empty store is refused")
        }
        try await step("key recovery: a provider loss with the key") {
            let home = MemoryHomeserver()
            let fixture = try FixtureService(seed: seed(), homeserver: home)
            let old = try await fixture.createSigner(vault: vault, store: FileStore(lost), origin: service)
            try await old.resume()
            let before = try await old.identityDoc()
            try await signerEnd(old)
            fixture.loseIdentity()

            let loss = try await fixture.surveyProviderLossWithKey(vault: vault, store: FileStore(lost),
                                                                   origin: service)
            let shown = try loss.survey()
            verify(shown.origin == service && shown.kind == .providerLoss(lost: before?.generation) &&
                shown.version == before?.version, "the survey shows the generation declared lost")
            let recovered = try await loss.declare(dropped: [], confirmation: .shownAndConfirmed)
            let after = try await recovered.identityDoc()
            verify(try recovered.status() == .signing, "the declared loss ends with a signing install")
            verify((after?.generation ?? 0) > shown.generation, "at a later generation")
            let used = await invalid { _ = try loss.survey() }
            verify(used, "its survey is used once")
            try await signerEnd(recovered)
        }
        check(completed == 15, "every key recovery check ran")
    } catch {
        check(false, "unexpected signer key recovery failure")
    }
}
