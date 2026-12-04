package crypto4s

sealed abstract class DecryptionException(message: String, cause: Exception | Null) extends Exception(message, cause)

object DecryptionException {

  /** The key or the context differs from the one the ciphertext was made with, or the ciphertext was altered. Which of these happened
    * cannot be told apart.
    */
  final class AuthenticationFailed(cause: Exception)
    extends DecryptionException("Ciphertext could not be authenticated with this key and context", cause)

  final class InvalidCiphertext(message: String, cause: Exception | Null = null) extends DecryptionException(message, cause)
}
