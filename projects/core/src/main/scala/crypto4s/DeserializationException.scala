package crypto4s

/** Why bytes could not be turned into a value by a [[Deserializable]]. A user-defined [[Deserializable]] reports its own failure by
  * extending this class.
  */
abstract class DeserializationException(message: String, cause: Exception | Null = null) extends Exception(message, cause)

object DeserializationException {
  final class InvalidKeyBytes(keyType: String, cause: Exception) extends DeserializationException(s"Failed to deserialize $keyType", cause)

  final class InvalidCertificateBytes(certificateType: String, cause: Exception)
    extends DeserializationException(s"Failed to deserialize $certificateType", cause)
}
