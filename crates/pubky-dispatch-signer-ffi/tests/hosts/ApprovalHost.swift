// The Swift host's checks of reviewing and approving an app request.
import Foundation
import PubkyDispatchSigner

private let sampleExtraPath = "/pub/sample/extra.json"
private let samplePairedPath = "/pub/sample/paired.json"
private let sampleOwnPath = "/pub/sample/own.json"

/// Check app request review, declines, consent, approval and claim delivery (Dispatch spec 12.1).
func checkApproval() async {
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
        try await step("approval: review, decline, consent, approve and claim delivery") {
            let service = try FixtureService(seed: seed(), homeserver: MemoryHomeserver())
            let signer = try await service.createSigner(vault: vault, store: FileStore(root),
                                                        origin: "https://dispatch.example")
            try await signer.resume()
            let fixture = try fixtureSampleAppRequest(withGrantPaths: true)
            let recordPath = String(fixture.auth.caps.split(separator: ":", maxSplits: 1)[0])

            do {
                _ = try await signer.review(request: fixture.request, auth: fixture.auth,
                                            authSecret: Data(count: 31))
                check(false, "short auth secret was accepted")
            } catch SignerFfiError.InvalidInput {
                verify(true, "short auth secret is invalid input")
            }

            var otherSecret = fixture.authSecret
            otherSecret[otherSecret.startIndex] ^= 1
            do {
                _ = try await signer.review(request: fixture.request, auth: fixture.auth, authSecret: otherSecret)
                check(false, "another auth secret was accepted")
            } catch let failure as SignerFfiError {
                guard case .Refused(let kind, _, _, _, _, _, _, _, _, let step, let reason, _, _) = failure,
                      let reason else {
                    check(false, "another auth secret gave no refusal reason")
                    return
                }
                verify(kind == .appRequest && step == .authBinding && reason.protocol == nil &&
                       reason.reason.hasPrefix("invalid: Dispatch wire 3.9 step 2:") &&
                       !String(describing: failure).contains("Dispatch wire 3.9") &&
                       String(reflecting: reason) == "RefusalReason(<redacted>)",
                       "another auth secret is refused at the auth binding step")
            }

            do {
                _ = try await signer.approved(requestHash: Data(count: 31))
                check(false, "short request hash was accepted")
            } catch SignerFfiError.InvalidInput {
                verify(true, "short request hash is invalid input")
            }

            do {
                _ = try await signer.holdsClaim(requestHash: Data(count: 31))
                check(false, "short request hash was accepted by holdsClaim")
            } catch SignerFfiError.InvalidInput {
                verify(true, "short request hash is invalid input for holdsClaim")
            }

            let review = try await signer.review(request: fixture.request, auth: fixture.auth,
                                                 authSecret: fixture.authSecret)
            let summary = try review.summary()
            let requestHash = try review.requestHash()
            verify(String(reflecting: summary) == "AppReviewView(<redacted>)" &&
                   Mirror(reflecting: summary).children.isEmpty,
                   "review summary description and reflection are redacted")
            verify(summary.appId == fixture.appId &&
                   summary.requestHash == requestHash &&
                   summary.scopes == ["sample-a:private-label", "sample-b"] &&
                   summary.permissions == ["claims.read", "lists.read"] &&
                   summary.keyed == ["sample-a:private-label"] &&
                   !summary.renews &&
                   summary.grantPaths.count == 3 &&
                   summary.grantPaths.prefix(2).allSatisfy { $0.access == .readWrite && $0.purpose != nil } &&
                   summary.grantPaths[2].path == sampleOwnPath &&
                   summary.grantPaths[2].access == .read &&
                   summary.grantPaths[2].purpose == nil &&
                   summary.declined.isEmpty,
                   "review summary matches request")

            do {
                try review.decline(paths: [recordPath])
                check(false, "app record path was declined")
            } catch let failure as SignerFfiError {
                guard case .Refused(let kind, _, _, _, _, _, _, _, _, _, _, let path, _) = failure,
                      let path else {
                    check(false, "the record path's refusal names no path")
                    return
                }
                let declined = try review.declined()
                // The member holds the path; no description of the error or of the value shows it.
                let shown = [String(describing: failure), String(reflecting: failure),
                             failure.localizedDescription, String(describing: path),
                             String(reflecting: path)]
                verify(kind == .notDeclinable && path.path == recordPath && declined.isEmpty &&
                       !shown.contains { $0.contains(recordPath) } &&
                       String(reflecting: path) == "UndeclinablePath(<redacted>)" &&
                       Mirror(reflecting: path).children.isEmpty,
                       "app record path is not declinable")
            }

            do {
                try review.decline(paths: [sampleExtraPath])
                check(false, "declining extra alone succeeded")
            } catch let failure as SignerFfiError {
                guard case .Refused(let kind, _, _, _, _, _, _, _, _, _, let reason, let path, _) = failure,
                      let reason else {
                    check(false, "the protocol's refusal gives no reason")
                    return
                }
                let declined = try review.declined()
                // The member holds the reason; no description of the error or of the value shows it.
                let shown = [String(describing: failure), String(reflecting: failure),
                             failure.localizedDescription, String(describing: reason),
                             String(reflecting: reason)]
                verify(kind == .protocolRule && path == nil &&
                       reason == RefusalReason(protocol: "sample",
                                               reason: "paired sample data requires extra sample data") &&
                       !shown.contains { $0.contains("requires") || $0.contains("\"sample\"") } &&
                       Mirror(reflecting: reason).children.isEmpty &&
                       declined.isEmpty,
                       "protocol rule refuses declining extra alone")
            }

            try review.decline(paths: [samplePairedPath])
            verify(try review.declined() == [samplePairedPath], "declining paired path succeeds")
            let savedConsent = try review.consent()

            let otherFixture = try fixtureSampleAppRequest(withGrantPaths: false)
            let other = try await signer.review(request: otherFixture.request, auth: otherFixture.auth,
                                                authSecret: otherFixture.authSecret)
            do {
                try other.applyConsent(consent: savedConsent)
                check(false, "mismatched consent was applied")
            } catch SignerFfiError.Refused(let kind, _, _, _, _, _, _, _, _, _, _, _, _) {
                let declined = try other.declined()
                verify(kind == .approvalChanged && declined.isEmpty,
                       "mismatched consent reports approval changed")
            }

            let fresh = try await signer.review(request: fixture.request, auth: fixture.auth,
                                                authSecret: fixture.authSecret)
            do {
                try fresh.applyConsent(consent: Data("not-json".utf8))
                check(false, "unreadable consent was applied")
            } catch SignerFfiError.InvalidInput {
                verify(true, "unreadable consent is invalid input")
            }
            try fresh.applyConsent(consent: savedConsent)
            verify(try fresh.declined() == [samplePairedPath], "saved consent reapplies declines")

            let approved = try await fresh.approve()
            do {
                _ = try await fresh.approve()
                check(false, "consumed review was approved twice")
            } catch SignerFfiError.InvalidInput {
                verify(true, "consumed review cannot be approved twice")
            }

            verify(String(reflecting: approved) == "ApprovedRequestView(<redacted>)" &&
                   Mirror(reflecting: approved).children.isEmpty,
                   "approved request description and reflection are redacted")
            verify(approved.appId == fixture.appId &&
                   approved.caps == "\(recordPath):rw,\(sampleExtraPath):rw,\(sampleOwnPath):r" &&
                   !approved.caps.contains(samplePairedPath) &&
                   !approved.claim.isEmpty,
                   "approved request omits declined path and carries claim")

            let held = try await signer.approved(requestHash: approved.request)
            verify(held == approved, "signer.approved returns the held claim")
            verify(try await signer.holdsClaim(requestHash: approved.request),
                   "signer.holdsClaim sees the held claim")
            try await signer.claimDelivered(requestHash: approved.request)
            verify(try await signer.approved(requestHash: approved.request) == nil,
                   "claim_delivered drops the held claim")
            verify(try await signer.holdsClaim(requestHash: approved.request) == false,
                   "claim_delivered leaves no claim held")
            try await signer.claimDelivered(requestHash: approved.request)

            let kept = try await signer.review(request: otherFixture.request, auth: otherFixture.auth,
                                               authSecret: otherFixture.authSecret)
            verify(try kept.summary().renews, "second request for listed keys is a renewal")
            try await signerEnd(signer)
            verify(try kept.summary().appId == otherFixture.appId,
                   "kept review still reads after close")
            do {
                _ = try await kept.approve()
                check(false, "kept review approved on closed signer")
            } catch SignerFfiError.InvalidInput(let reason) {
                verify(reason == "the signer is closed", "kept review approve is refused as closed")
            }
        }
        check(completed == 22, "every approval check ran")
    } catch {
        check(false, "unexpected signer approval failure")
    }
}
