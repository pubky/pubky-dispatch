// The Kotlin host's checks of reviewing and approving an app request.
package pubky.dispatch.signer.tests

import java.nio.file.Files
import pubky.dispatch.signer.*

private const val SAMPLE_EXTRA_PATH = "/pub/sample/extra.json"
private const val SAMPLE_PAIRED_PATH = "/pub/sample/paired.json"
private const val SAMPLE_OWN_PATH = "/pub/sample/own.json"

/** Check app request review, declines, consent, approval and claim delivery (Dispatch spec 12.1). */
suspend fun checkApproval() {
    var completed = 0
    fun verify(condition: Boolean, what: String) {
        require(condition, what)
        completed += 1
    }

    registerSampleProtocol()
    val root = Files.createTempDirectory("signer-approval")
    try {
        val vault = MemoryVault().also { it.import() }
        step("approval: review, decline, consent, approve and claim delivery") {
            FixtureService(seed(), MemoryHomeserver()).use { service ->
                service.createSigner(vault, FileStore(root), "https://dispatch.example").use { signer ->
                    signer.resume()
                    val fixture = fixtureSampleAppRequest(true)
                    val recordPath = fixture.auth.caps.substringBefore(":rw")

                    val shortSecret = try {
                        signer.review(fixture.request, fixture.auth, ByteArray(31))
                        false
                    } catch (_: SignerFfiException.InvalidInput) {
                        true
                    }
                    verify(shortSecret, "short auth secret is invalid input")

                    val otherSecret = fixture.authSecret.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
                    val authBinding = try {
                        signer.review(fixture.request, fixture.auth, otherSecret)
                        false
                    } catch (failure: SignerFfiException.Refused) {
                        val reason = failure.reason
                        failure.kind == RefusalKind.APP_REQUEST && failure.step == AppRequestStepKind.AUTH_BINDING &&
                            reason != null && reason.protocol == null &&
                            reason.reason.startsWith("invalid: Dispatch wire 3.9 step 2:") &&
                            !failure.message.orEmpty().contains("Dispatch wire 3.9") &&
                            reason.toString() == "RefusalReason(<redacted>)"
                    }
                    verify(authBinding, "another auth secret is refused at the auth binding step")

                    val shortHash = try {
                        signer.approved(ByteArray(31))
                        false
                    } catch (_: SignerFfiException.InvalidInput) {
                        true
                    }
                    verify(shortHash, "short request hash is invalid input")

                    val shortHeldHash = try {
                        signer.holdsClaim(ByteArray(31))
                        false
                    } catch (_: SignerFfiException.InvalidInput) {
                        true
                    }
                    verify(shortHeldHash, "short request hash is invalid input for holdsClaim")

                    val savedConsent = signer.review(fixture.request, fixture.auth, fixture.authSecret).use { review ->
                        val summary = review.summary()
                        verify(
                            summary.toString() == "AppReviewView(<redacted>)",
                            "review summary description is redacted",
                        )
                        verify(
                            summary.appId.contentEquals(fixture.appId) &&
                                summary.requestHash.contentEquals(review.requestHash()) &&
                                summary.scopes == listOf("sample-a:private-label", "sample-b") &&
                                summary.permissions == listOf("claims.read", "lists.read") &&
                                summary.keyed == listOf("sample-a:private-label") &&
                                !summary.renews &&
                                summary.grantPaths.size == 3 &&
                                summary.grantPaths.take(2).all {
                                    it.access == PathAccessKind.READ_WRITE && it.purpose != null
                                } &&
                                summary.grantPaths[2].path == SAMPLE_OWN_PATH &&
                                summary.grantPaths[2].access == PathAccessKind.READ &&
                                summary.grantPaths[2].purpose == null &&
                                summary.declined.isEmpty(),
                            "review summary matches request",
                        )

                        val notDeclinable = try {
                            review.decline(listOf(recordPath))
                            false
                        } catch (failure: SignerFfiException.Refused) {
                            // The member holds the path; no description of the error or the value shows it.
                            failure.kind == RefusalKind.NOT_DECLINABLE && failure.path?.path == recordPath &&
                                listOf(failure.message.orEmpty(), failure.toString(), failure.path.toString())
                                    .none { it.contains(recordPath) } &&
                                failure.path.toString() == "UndeclinablePath(<redacted>)"
                        }
                        verify(notDeclinable && review.declined().isEmpty(), "app record path is not declinable")

                        val protocolRule = try {
                            review.decline(listOf(SAMPLE_EXTRA_PATH))
                            false
                        } catch (failure: SignerFfiException.Refused) {
                            // The member holds the reason; no description of the error or the value shows it.
                            failure.kind == RefusalKind.PROTOCOL_RULE && failure.path == null &&
                                failure.reason == RefusalReason("sample", "paired sample data requires extra sample data") &&
                                listOf(failure.message.orEmpty(), failure.toString(), failure.reason.toString())
                                    .none { it.contains("requires") } &&
                                failure.reason.toString() == "RefusalReason(<redacted>)"
                        }
                        verify(protocolRule && review.declined().isEmpty(), "protocol rule refuses declining extra alone")

                        review.decline(listOf(SAMPLE_PAIRED_PATH))
                        verify(review.declined() == listOf(SAMPLE_PAIRED_PATH), "declining paired path succeeds")
                        review.consent()
                    }

                    val otherFixture = fixtureSampleAppRequest(false)
                    signer.review(otherFixture.request, otherFixture.auth, otherFixture.authSecret).use { other ->
                        val changed = try {
                            other.applyConsent(savedConsent)
                            false
                        } catch (failure: SignerFfiException.Refused) {
                            failure.kind == RefusalKind.APPROVAL_CHANGED
                        }
                        verify(changed && other.declined().isEmpty(), "mismatched consent reports approval changed")
                    }

                    val approved = signer.review(fixture.request, fixture.auth, fixture.authSecret).use { fresh ->
                        val badConsent = try {
                            fresh.applyConsent("not-json".toByteArray())
                            false
                        } catch (_: SignerFfiException.InvalidInput) {
                            true
                        }
                        verify(badConsent, "unreadable consent is invalid input")
                        fresh.applyConsent(savedConsent)
                        verify(fresh.declined() == listOf(SAMPLE_PAIRED_PATH), "saved consent reapplies declines")
                        val issued = fresh.approve()
                        val reused = try {
                            fresh.approve()
                            false
                        } catch (_: SignerFfiException.InvalidInput) {
                            true
                        }
                        verify(reused, "consumed review cannot be approved twice")
                        issued
                    }

                    verify(
                        approved.toString() == "ApprovedRequestView(<redacted>)",
                        "approved request description is redacted",
                    )
                    verify(
                        approved.appId.contentEquals(fixture.appId) &&
                            approved.caps == "$recordPath:rw,$SAMPLE_EXTRA_PATH:rw,$SAMPLE_OWN_PATH:r" &&
                            !approved.caps.contains(SAMPLE_PAIRED_PATH) &&
                            approved.claim.isNotEmpty(),
                        "approved request omits declined path and carries claim",
                    )

                    val held = checkNotNull(signer.approved(approved.request)) { "approved claim held" }
                    verify(
                        held.request.contentEquals(approved.request) &&
                            held.appId.contentEquals(approved.appId) &&
                            held.caps == approved.caps &&
                            held.claim.contentEquals(approved.claim),
                        "signer.approved returns the held claim",
                    )
                    verify(signer.holdsClaim(approved.request), "signer.holdsClaim sees the held claim")
                    signer.claimDelivered(approved.request)
                    verify(signer.approved(approved.request) == null, "claim_delivered drops the held claim")
                    verify(!signer.holdsClaim(approved.request), "claim_delivered leaves no claim held")
                    signer.claimDelivered(approved.request)

                    signer.review(otherFixture.request, otherFixture.auth, otherFixture.authSecret).use { kept ->
                        verify(kept.summary().renews, "second request for listed keys is a renewal")
                        signerEnd(signer)
                        verify(kept.summary().appId.contentEquals(otherFixture.appId), "kept review still reads after close")
                        val closed = try {
                            kept.approve()
                            false
                        } catch (failure: SignerFfiException.InvalidInput) {
                            failure.reason == "the signer is closed"
                        }
                        verify(closed, "kept review approve is refused as closed")
                    }
                }
            }
        }
        require(completed == 22, "every approval check ran")
    } finally {
        root.toFile().deleteRecursively()
    }
}
