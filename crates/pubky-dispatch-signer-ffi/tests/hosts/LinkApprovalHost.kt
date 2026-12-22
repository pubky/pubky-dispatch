// The Kotlin host's checks of approving an app from its sign-in link.
package pubky.dispatch.signer.tests

import java.nio.file.Files
import java.util.concurrent.CopyOnWriteArrayList
import pubky.dispatch.signer.*

/** Answers every grant as `answer` does, and keeps what it was asked for. */
private class Grants(private val answer: () -> GrantAnswer) : HostGrants {
    val asked = CopyOnWriteArrayList<Pair<String, String>>()

    override suspend fun approveGrant(link: String, caps: String): GrantAnswer {
        asked.add(link to caps)
        return answer()
    }
}

/** Check review_link, approve_link and resume_approvals (Dispatch wire 3.10.1). */
suspend fun checkLinkApproval() {
    var completed = 0
    fun verify(condition: Boolean, what: String) {
        require(condition, what)
        completed += 1
    }

    registerSampleProtocol()
    val roots = List(4) { Files.createTempDirectory("signer-link-approval") }
    val origin = "https://dispatch.example"
    try {
        val vault = MemoryVault().also { it.import() }
        step("link approval: pending, resumed after a restart, granted once") {
            FixtureService(seed(), MemoryHomeserver()).use { service ->
                FixtureRelay().use { relay ->
                    val link = relay.signInLink(true)
                    val none = Grants { throw IllegalStateException("no grant is due") }
                    val summary = service.createSigner(vault, FileStore(roots[0]), origin).use { signer ->
                        signer.resume()
                        val malformed = try {
                            signer.reviewLink("pubkyauth://signin_grant?secret=hidden")
                            false
                        } catch (failure: SignerFfiException.Refused) {
                            failure.kind == RefusalKind.APP_REQUEST && !failure.toString().contains("hidden")
                        }
                        verify(malformed, "a malformed link is refused")

                        val summary = signer.reviewLink(link).use { review ->
                            val summary = review.summary()
                            review.decline(listOf(summary.grantPaths[1].path))
                            relay.refusePosts(true)
                            val outcome = review.approveLink(none)
                            verify(
                                outcome == LinkApprovalOutcome.PENDING && relay.posts() == 0uL && none.asked.isEmpty(),
                                "an approval whose relay fails is pending, without a grant",
                            )
                            summary
                        }
                        signerEnd(signer)
                        summary
                    }

                    relay.refusePosts(false)
                    service.openSigner(vault, FileStore(roots[0])).use { signer ->
                        val unsent = Grants { GrantAnswer.NOT_SENT }
                        val pending = signer.resumeApprovals(unsent)
                        verify(
                            pending.approvals.single().outcome == LinkApprovalOutcome.PENDING &&
                                pending.approvals.single().appId.contentEquals(summary.appId) &&
                                pending.due != null && pending.dueError == null,
                            "a grant that wasn't sent leaves the approval pending, and the periodic work ran",
                        )
                        verify(
                            pending.toString() == "ResumedApprovalsView(<redacted>)" &&
                                pending.approvals.single().toString() == "ResumedApprovalView(<redacted>)",
                            "the resumed approvals' descriptions are redacted",
                        )
                        val channels = relay.channels()
                        val done = Grants { GrantAnswer.DONE }
                        val outcome = signer.resumeApprovals(done).approvals.single().outcome
                        verify(outcome == LinkApprovalOutcome.COMPLETED, "a grant made completes the approval")
                        val caps = summary.askedCaps.replace(",${summary.grantPaths[1].path}:rw", "")
                        verify(
                            unsent.asked.toList() == listOf(link to caps) && done.asked.toList() == listOf(link to caps),
                            "the grant is asked for with the link and the caps left",
                        )
                        verify(channels > 0uL && relay.channels() == channels, "the same claim was posted each time")
                        verify(signer.resumeApprovals(none).approvals.isEmpty(), "a finished approval isn't repeated")
                        signerEnd(signer)
                    }
                    verify(none.asked.isEmpty(), "no other grant was asked for")
                }
            }
        }
        for ((thrown, root) in listOf(GrantFailure.Unknown(), IllegalStateException("private")).zip(roots.drop(2))) {
            step("link approval: a grant that may have been made is never repeated") {
                FixtureService(seed(), MemoryHomeserver()).use { service ->
                    FixtureRelay().use { relay ->
                        service.createSigner(vault, FileStore(root), origin).use { signer ->
                            signer.resume()
                            val link = relay.signInLink(true)
                            val lost = Grants { throw thrown }
                            val outcome = signer.reviewLink(link).use { it.approveLink(lost) }
                            verify(outcome == LinkApprovalOutcome.UNCONFIRMED, "an unknown grant is unconfirmed")
                            val resumed = signer.resumeApprovals(lost).approvals.single().outcome
                            verify(
                                resumed == LinkApprovalOutcome.UNCONFIRMED && lost.asked.size == 1,
                                "an unknown grant isn't asked for again",
                            )
                            signerEnd(signer)
                        }
                    }
                }
            }
        }
        step("link approval: a forbidden relay is refused, a revoked app's approval is dropped") {
            FixtureService(seed(), MemoryHomeserver()).use { service ->
                FixtureRelay().use { relay ->
                    service.createSigner(vault, FileStore(roots[1]), origin).use { signer ->
                        signer.resume()
                        val link = relay.signInLink(true)
                        val forbidden = try {
                            signer.reviewLink(link.replace("relay=http%3A", "relay=https%3A"))
                            false
                        } catch (failure: SignerFfiException.InvalidInput) {
                            !failure.reason.contains("127.0.0.1")
                        }
                        verify(forbidden, "a link over a private address is refused")

                        val none = Grants { throw IllegalStateException("no grant is due") }
                        relay.refusePosts(true)
                        signer.reviewLink(link).use { review ->
                            val appId = review.summary().appId
                            review.approveLink(none)
                            signer.revoke(appId, null, UserConfirmation.SHOWN_AND_CONFIRMED)
                        }
                        val ended = signer.resumeApprovals(none).approvals.single().outcome
                        verify(
                            ended == LinkApprovalOutcome.DROPPED && none.asked.isEmpty(),
                            "the approval of a revoked app is dropped",
                        )
                        signerEnd(signer)
                    }
                }
            }
        }
        require(completed == 15, "every link approval check ran")
    } finally {
        roots.forEach { it.toFile().deleteRecursively() }
    }
}
