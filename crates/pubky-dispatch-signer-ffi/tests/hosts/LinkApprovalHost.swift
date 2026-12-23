// The Swift host's checks of approving an app from its sign-in link.
import Foundation
import PubkyDispatchSigner

private struct HostFault: Error { let text: String }

/// Answers every grant as `answer` does, and keeps what it was asked for.
private actor Grants: HostGrants {
    struct Asked: Equatable { let link: String, caps: String }

    private let answer: @Sendable () throws -> GrantAnswer
    private(set) var asked: [Asked] = []

    init(_ answer: @escaping @Sendable () throws -> GrantAnswer) { self.answer = answer }

    func approveGrant(link: String, caps: String) async throws -> GrantAnswer {
        asked.append(Asked(link: link, caps: caps))
        return try answer()
    }
}

/// Check review_link, approve_link and resume_approvals (Dispatch wire 3.10.1).
func checkLinkApproval() async {
    var completed = 0
    func verify(_ condition: Bool, _ what: String) {
        check(condition, what)
        completed += 1
    }

    let roots = (0..<4).map { _ in
        FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    }
    let origin = "https://dispatch.example"
    do {
        try registerSampleProtocol()
        for root in roots {
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false,
                                                    attributes: [.posixPermissions: 0o700])
        }
        defer { for root in roots { try? FileManager.default.removeItem(at: root) } }
        let vault = MemoryVault()
        vault.importSeed()
        try await step("link approval: pending, resumed after a restart, granted once") {
            let service = try FixtureService(seed: seed(), homeserver: MemoryHomeserver())
            let relay = try FixtureRelay()
            let link = try relay.signInLink(withGrantPaths: true)
            let none = Grants { throw HostFault(text: "no grant is due") }

            let first = try await service.createSigner(vault: vault, store: FileStore(roots[0]), origin: origin)
            try await first.resume()
            do {
                _ = try await first.reviewLink(link: "pubkyauth://signin_grant?secret=hidden")
                check(false, "a malformed link was accepted")
            } catch let failure as SignerFfiError {
                guard case .Refused(let kind, _, _, _, _, _, _, _, _, _, _, _, _) = failure else {
                    check(false, "a malformed link gave no refusal")
                    return
                }
                verify(kind == .appRequest && !String(reflecting: failure).contains("hidden"),
                       "a malformed link is refused")
            }
            let review = try await first.reviewLink(link: link)
            let summary = try review.summary()
            let declined = summary.grantPaths[1].path
            try review.decline(paths: [declined])
            relay.refusePosts(refusing: true)
            let stopped = try await review.approveLink(grants: none)
            let early = await none.asked
            verify(stopped == .pending && relay.posts() == 0 && early.isEmpty,
                   "an approval whose relay fails is pending, without a grant")
            try await signerEnd(first)

            relay.refusePosts(refusing: false)
            let signer = try await service.openSigner(vault: vault, store: FileStore(roots[0]))
            let unsent = Grants { .notSent }
            let pending = try await signer.resumeApprovals(grants: unsent)
            verify(pending.approvals.map(\.outcome) == [.pending] &&
                   pending.approvals.map(\.appId) == [summary.appId] &&
                   pending.due != nil && pending.dueError == nil,
                   "a grant that wasn't sent leaves the approval pending, and the periodic work ran")
            verify(String(reflecting: pending) == "ResumedApprovalsView(<redacted>)" &&
                   String(reflecting: pending.approvals[0]) == "ResumedApprovalView(<redacted>)" &&
                   Mirror(reflecting: pending).children.isEmpty,
                   "the resumed approvals' descriptions are redacted")
            let channels = relay.channels()
            let done = Grants { .done }
            let finished = try await signer.resumeApprovals(grants: done)
            verify(finished.approvals.map(\.outcome) == [.completed], "a grant made completes the approval")
            let caps = summary.askedCaps.replacingOccurrences(of: ",\(declined):rw", with: "")
            let expected = [Grants.Asked(link: link, caps: caps)]
            let askedUnsent = await unsent.asked, askedDone = await done.asked
            verify(askedUnsent == expected && askedDone == expected,
                   "the grant is asked for with the link and the caps left")
            verify(channels > 0 && relay.channels() == channels, "the same claim was posted each time")
            let over = try await signer.resumeApprovals(grants: none)
            verify(over.approvals.isEmpty, "a finished approval isn't repeated")
            try await signerEnd(signer)
            let late = await none.asked
            verify(late.isEmpty, "no other grant was asked for")
        }
        let unknown: [any Error] = [GrantFailure.Unknown, HostFault(text: "private")]
        for (thrown, root) in zip(unknown, roots.dropFirst(2)) {
            try await step("link approval: a grant that may have been made is never repeated") {
                let service = try FixtureService(seed: seed(), homeserver: MemoryHomeserver())
                let relay = try FixtureRelay()
                let signer = try await service.createSigner(vault: vault, store: FileStore(root), origin: origin)
                try await signer.resume()
                let lost = Grants { throw thrown }
                let review = try await signer.reviewLink(link: relay.signInLink(withGrantPaths: true))
                let outcome = try await review.approveLink(grants: lost)
                verify(outcome == .unconfirmed, "an unknown grant is unconfirmed")
                let resumed = try await signer.resumeApprovals(grants: lost)
                let asked = await lost.asked
                verify(resumed.approvals.map(\.outcome) == [.unconfirmed] && asked.count == 1,
                       "an unknown grant isn't asked for again")
                try await signerEnd(signer)
            }
        }
        try await step("link approval: a forbidden relay is refused, a revoked app's approval is dropped") {
            let service = try FixtureService(seed: seed(), homeserver: MemoryHomeserver())
            let relay = try FixtureRelay()
            let signer = try await service.createSigner(vault: vault, store: FileStore(roots[1]), origin: origin)
            try await signer.resume()
            let link = try relay.signInLink(withGrantPaths: true)
            do {
                let forbidden = link.replacingOccurrences(of: "relay=http%3A", with: "relay=https%3A")
                _ = try await signer.reviewLink(link: forbidden)
                check(false, "a link over a private address was accepted")
            } catch SignerFfiError.InvalidInput(let reason) {
                verify(!reason.contains("127.0.0.1"), "a link over a private address is refused")
            }

            let none = Grants { throw HostFault(text: "no grant is due") }
            relay.refusePosts(refusing: true)
            let review = try await signer.reviewLink(link: link)
            let appId = try review.summary().appId
            _ = try await review.approveLink(grants: none)
            _ = try await signer.revoke(appId: appId, distrustFrom: nil, confirmation: .shownAndConfirmed)
            let ended = try await signer.resumeApprovals(grants: none)
            let asked = await none.asked
            verify(ended.approvals.map(\.outcome) == [.dropped] && asked.isEmpty,
                   "the approval of a revoked app is dropped")
            try await signerEnd(signer)
        }
        check(completed == 15, "every link approval check ran")
    } catch {
        check(false, "unexpected signer link approval failure")
    }
}
