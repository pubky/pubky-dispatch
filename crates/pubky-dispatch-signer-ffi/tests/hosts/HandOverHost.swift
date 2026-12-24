// The Swift host's checks of handing the identity over to another signer, its abort, the
// take-over on the new install, and a take-back.
import Foundation
import PubkyDispatchSigner

private let handOverBackupPath = "/priv/pubky-dispatch/v1/signer-backup.json"
private let handOverOrigin = "https://dispatch.example"

/// A Homeserver in memory whose writes of one path can be made to fail.
actor SwitchingHomeserver: HostHomeserver {
    private var files: [String: Data] = [:]
    private var failingPut: String?

    func failPuts(of path: String?) { failingPut = path }

    func get(path: String, limit: UInt64) async throws -> Data? { files[path] }

    func put(path: String, bytes: Data) async throws {
        if path == failingPut { throw HomeserverFailure.Other }
        files[path] = bytes
    }

    func delete(path: String) async throws { files.removeValue(forKey: path) }
}

/// A vault holding the fixed test keys of the fixture's joined app `index`: 32 bytes
/// `10 + index`, then 32 bytes `50 + index`.
private func appKeysVault(_ index: UInt8) -> MemoryVault {
    let vault = MemoryVault()
    vault.replace(Data(repeating: 10 + index, count: 32) + Data(repeating: 50 + index, count: 32))
    vault.loads(64)
    return vault
}

/// A vault for the one-time key of a hand-over: 64 bytes, on this device only in a real host.
private func handOverKeyVault() -> MemoryVault {
    let vault = MemoryVault()
    vault.loads(64)
    return vault
}

/// A vault holding what `vault` holds, whose deletions fail as while the device is locked.
private func lockedHandOverKeyVault(_ vault: MemoryVault) -> MemoryVault {
    let locked = MemoryVault(failing: "delete", failure: VaultFailure.Locked)
    locked.replace(vault.holds() ?? Data())
    locked.loads(64)
    return locked
}

/// The refusal `error` carries, directly or as a take-over's failure.
private func refusalKind(_ error: any Error) -> RefusalKind? {
    if case .Refused(let kind, _, _, _, _, _, _, _, _, _, _, _, _)? = error as? SignerFfiError {
        return kind
    }
    if case .Failed(let inner)? = error as? TakeOverError {
        return refusalKind(inner)
    }
    return nil
}

/// Check the hand-over, its abort, the take-over after an interruption, and a take-back
/// (Dispatch spec 12.8, Dispatch wire 3.12).
func checkHandOver() async {
    var completed = 0
    func verify(_ condition: Bool, _ what: String) {
        check(condition, what)
        completed += 1
    }

    let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    do {
        try registerSampleProtocol()
        let dirs = ["old", "new", "back-old", "back-new"].map { root.appendingPathComponent($0) }
        for dir in dirs {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true,
                                                    attributes: [.posixPermissions: 0o700])
        }
        defer { try? FileManager.default.removeItem(at: root) }

        try await step("hand-over: interrupted, aborted, then taken over after an interruption") {
            let service = try FixtureService(seed: seed(), homeserver: SwitchingHomeserver())
            let oldVault = MemoryVault()
            oldVault.importSeed()
            let old = try await service.createSignerWithJoinedApps(vault: oldVault, store: FileStore(dirs[0]),
                                                                   origin: handOverOrigin, apps: 1)
            let appId = service.joinedAppIds()[0]
            guard let handed = try await old.identityDoc() else {
                check(false, "the old install's identity document")
                return
            }
            do {
                try await old.handOverTo(request: try fixtureSampleAppRequest(withGrantPaths: false).request,
                                         confirmation: .shownAndConfirmed)
                check(false, "a request that asks for no hand-over was accepted")
            } catch let failure as SignerFfiError {
                verify(refusalKind(failure) == .noHandOverAsked, "a request that asks for no hand-over is refused")
            }
            let oneTime = handOverKeyVault()
            let request = try service.joinedAppHandOverRequest(index: 0,
                                                               handOverKey: try await newHandOverKey(vault: oneTime))

            // The hand-over's answer is lost: it is kept, and sent again.
            service.loseNextHandOverAnswer()
            do {
                try await old.handOverTo(request: request, confirmation: .shownAndConfirmed)
                check(false, "a hand-over whose answer was lost succeeded")
            } catch is SignerFfiError {
                verify(true, "a hand-over whose answer was lost fails")
            }
            verify(try old.status() == .handingOver(toApp: appId), "the hand-over is kept")
            try await old.resume()
            let outcome = try await old.abortHandOver(confirmation: .shownAndConfirmed)
            verify(outcome == .aborted(version: handed.version + 2), "the abort wins at the version plus 2")
            verify(String(reflecting: outcome) == "HandOverAbortOutcome(<redacted>)",
                   "the outcome's description is redacted")
            verify(try old.status() == .signing, "the old install signs again")

            // Handed over again; the new install's first delivery loses its answer.
            try await old.handOverTo(request: request, confirmation: .shownAndConfirmed)
            let app = try service.joinedAppReceiving(index: 0)
            verify(String(reflecting: app) == "ReceivingAppInfo(<redacted>)", "the app's facts are redacted")
            let newVault = MemoryVault()
            do {
                _ = try await service.receiveHandOver(vault: newVault, store: FileStore(dirs[1]),
                                                      appKeysVault: MemoryVault(), handOverKeyVault: oneTime,
                                                      app: app)
                check(false, "a take-over without the app's keys succeeded")
            } catch let failure as TakeOverError {
                guard case .AppKeys(let kind) = failure else { throw failure }
                verify(kind == .missing, "the app's missing keys are named as such")
                verify(String(describing: failure).lowercased().contains("missing"),
                       "the app-key failure is described")
            }
            service.loseNextIdentityAnswer()
            do {
                _ = try await service.receiveHandOver(vault: newVault, store: FileStore(dirs[1]),
                                                      appKeysVault: appKeysVault(0), handOverKeyVault: oneTime,
                                                      app: app)
                check(false, "a take-over whose answer was lost succeeded")
            } catch TakeOverError.Failed {
                verify(true, "an interrupted take-over fails")
            }
            verify(newVault.holds() == nil, "the key isn't stored before the delivery won")

            // It wins, but the one-time key can't be deleted: the next start opens the signer, whose
            // vault holds the key now, and finds that the take-over isn't over.
            do {
                _ = try await service.resumeTakeOver(vault: newVault, store: FileStore(dirs[1]),
                                                     handOverKeyVault: lockedHandOverKeyVault(oneTime),
                                                     identity: try old.identity())
                check(false, "a take-over whose one-time key stays succeeded")
            } catch TakeOverError.Failed(let failure) {
                guard case .HandOverKey = failure else { throw failure }
                verify(true, "a one-time key that stays stops the take-over")
            }
            let started = try await service.openSigner(vault: newVault, store: FileStore(dirs[1]))
            verify(try started.status() == .takingOver, "the start finds the take-over")
            do {
                try await started.resume()
                check(false, "a start as any other ended the take-over")
            } catch {
                verify(refusalKind(error) == .takingOver, "only the take-over's own call goes on with it")
            }
            try await signerEnd(started)
            let new = try await service.resumeTakeOver(vault: newVault, store: FileStore(dirs[1]),
                                                       handOverKeyVault: oneTime, identity: try old.identity())
            verify(try new.status() == .signing, "the resumed take-over signs")
            verify(newVault.holds() == seed(), "the new install's vault holds the key")
            verify(oneTime.holds() == nil, "the one-time key is deleted")
            do {
                try await old.resume()
                check(false, "the old install went on signing")
            } catch SignerFfiError.HandedOver(let install) {
                verify(install == (try new.installId()), "the old install finds the new one")
            }
            verify(oldVault.holds() == nil, "the old install deleted the key")
            try await signerEnd(new)
            try? await old.shutdown()
        }

        try await step("hand-over: taken back from a new signer lost before its backup") {
            let home = SwitchingHomeserver()
            let service = try FixtureService(seed: seed(), homeserver: home)
            let oldVault = MemoryVault()
            oldVault.importSeed()
            let old = try await service.createSignerWithJoinedApps(vault: oldVault, store: FileStore(dirs[2]),
                                                                   origin: handOverOrigin, apps: 1)
            let oneTime = handOverKeyVault()
            let request = try service.joinedAppHandOverRequest(index: 0,
                                                               handOverKey: try await newHandOverKey(vault: oneTime))
            try await old.handOverTo(request: request, confirmation: .shownAndConfirmed)
            await home.failPuts(of: handOverBackupPath)
            let new = try await service.receiveHandOver(vault: MemoryVault(), store: FileStore(dirs[3]),
                                                        appKeysVault: appKeysVault(0),
                                                        handOverKeyVault: oneTime,
                                                        app: try service.joinedAppReceiving(index: 0))
            let won = try await new.identityDoc()
            try await new.shutdown()
            await home.failPuts(of: nil)
            do {
                try await old.resume()
                check(false, "an unproven successor was taken as proven")
            } catch {
                verify(refusalKind(error) == .successorUnproven, "the successor is unproven")
            }
            verify(oldVault.holds() == seed(), "the old install keeps the key")
            let back = try await old.takeBack(confirmation: .shownAndConfirmed)
            verify(back.version > (won?.version ?? .max), "the take-back is above the new signer's version")
            verify(try old.status() == .signing, "the old install signs again")
            try await signerEnd(old)
        }
        check(completed == 23, "every hand-over check ran")
    } catch {
        check(false, "unexpected hand-over failure: \(refusalKind(error).map { "\($0)" } ?? "untyped")")
    }
}
