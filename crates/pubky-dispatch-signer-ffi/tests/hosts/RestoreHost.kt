// The Kotlin host's checks of restoring the signer from its backup.
package pubky.dispatch.signer.tests

import java.nio.file.Files
import pubky.dispatch.signer.*

private const val BACKUP_PATH = "/priv/pubky-dispatch/v1/signer-backup.json"

/** Check the restore on a new store, in place, and its refusals (Dispatch spec 12.8). */
suspend fun checkRestore() {
    var completed = 0
    fun verify(condition: Boolean, what: String) {
        require(condition, what)
        completed += 1
    }

    suspend fun refusal(call: suspend () -> Unit): RefusalKind? = try {
        call()
        null
    } catch (failure: SignerFfiException.Refused) {
        failure.kind
    }

    // `old`'s next change finds the version naming `signing`, and `old` stops signing.
    suspend fun stopped(old: Signer, signing: Signer): Boolean {
        val install = signing.installId()
        val named = try {
            old.setRecordMaxAge(3_600uL)
            null
        } catch (failure: SignerFfiException.NotNamed) {
            failure.install
        }
        val status = old.status()
        return named?.contentEquals(install) == true &&
            status is SignerStatus.ManagedBy && status.install.contentEquals(install)
    }

    registerSampleProtocol()
    val root = Files.createTempDirectory("signer-restore")
    try {
        val vault = MemoryVault().also { it.import() }
        val confirmed = UserConfirmation.SHOWN_AND_CONFIRMED
        step("restore: on a new store, in place, and refused") {
            val home = MemoryHomeserver()
            val (first, second, empty) = listOf("first", "second", "empty").map {
                Files.createDirectory(root.resolve(it))
            }
            FixtureService(seed(), home).use { service ->
                val old = service.createSigner(vault, FileStore(first), "https://dispatch.example")
                old.resume()
                val appId = old.fixtureApproveSampleApp()
                val restored = service.restoreSigner(vault, FileStore(second), confirmed)
                verify(restored.status() == SignerStatus.Signing, "the restored install signs")
                val firstInstall = old.installId()
                verify(!restored.installId().contentEquals(firstInstall), "with a signer ID of its own")
                verify(restored.apps().singleOrNull()?.appId?.contentEquals(appId) == true,
                    "the backup's app is restored")
                verify(stopped(old, restored), "the old install stops signing")

                val taken = old.restore(confirmed)
                val theirs = checkNotNull(restored.identityDoc())
                verify(taken.version > theirs.version && old.status() == SignerStatus.Signing,
                    "the old install takes over in place")
                val installId = old.installId()
                verify(!installId.contentEquals(firstInstall) &&
                    !installId.contentEquals(restored.installId()), "under a new signer ID")
                verify(stopped(restored, old), "the restored install stops signing")

                home.delete(BACKUP_PATH)
                verify(refusal { restored.restore(confirmed) } == RefusalKind.NO_BACKUP,
                    "an in-place restore without a backup is refused")
                verify(restored.status() is SignerStatus.ManagedBy, "and changes nothing")
                signerEnd(restored)
                signerEnd(old)

                verify(refusal { service.restoreSigner(vault, FileStore(first), confirmed) } ==
                    RefusalKind.ALREADY_SET_UP, "a store set up already is refused")
                verify(refusal {
                    service.restoreSignerOverUnusable(vault, FileStore(empty),
                        RecordsDiscardedConfirmation.SHOWN_AND_CONFIRMED)
                } == RefusalKind.NOT_SET_UP, "restoring over the records of an empty store is refused")
                service.openSigner(vault, FileStore(first)).use { reopened ->
                    verify(reopened.status() == SignerStatus.Signing, "the refused store still opens and signs")
                    signerEnd(reopened)
                }

                // With the backup gone, the key alone goes on, and the app no copy of whose
                // certificate is found is cut off.
                val byOwnAction = RestoreConfirmation.BY_OWN_ACTION
                val own = service.restoreOwn(vault, FileStore(empty), installId, byOwnAction)
                val ownInstall = own.signer.installId()
                verify(own.signer.status() == SignerStatus.Signing && !ownInstall.contentEquals(installId),
                    "the app goes on by itself while its own install is named")
                verify(own.cutOff.singleOrNull()?.contentEquals(appId) == true && !own.recordsReplaced,
                    "and learns which app must connect again")
                signerEnd(own.signer)
                val named = try {
                    service.restoreOwn(vault, FileStore(first), installId, byOwnAction)
                    null
                } catch (failure: SignerFfiException.NotNamed) {
                    failure.install
                }
                verify(named?.contentEquals(ownInstall) == true, "another install keeps the role")
                val takenOver = service.takeOverSigning(vault, FileStore(first), byOwnAction)
                verify(takenOver.signer.status() == SignerStatus.Signing, "until the user takes over")
                signerEnd(takenOver.signer)
            }
        }
        require(completed == 16, "every restore check ran")
    } finally {
        root.toFile().deleteRecursively()
    }
}
