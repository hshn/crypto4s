package crypto4s

sealed abstract class DeserializationException(message: String, cause: Exception | Null) extends Exception(message, cause)

object DeserializationException {
  final class InvalidKeyBytes(keyType: String, cause: Exception) extends DeserializationException(s"Failed to deserialize $keyType", cause)

  final class InvalidCertificateBytes(certificateType: String, cause: Exception)
    extends DeserializationException(s"Failed to deserialize $certificateType", cause)

  /** The bytes are not a valid value of a user-defined [[Deserializable]]'s type. `message` says what was wrong with them. */
  final class InvalidBytes(message: String, cause: Exception | Null = null) extends DeserializationException(message, cause)
}
