package crypto4s

import java.nio.charset.CharacterCodingException

sealed abstract class DeserializationException(message: String, cause: Exception) extends Exception(message, cause)

object DeserializationException {
  final class InvalidKeyBytes(keyType: String, cause: Exception) extends DeserializationException(s"Failed to deserialize $keyType", cause)

  final class InvalidCertificateBytes(certificateType: String, cause: Exception)
    extends DeserializationException(s"Failed to deserialize $certificateType", cause)

  final class InvalidUtf8Bytes(cause: CharacterCodingException)
    extends DeserializationException("Failed to deserialize UTF-8 string", cause)
}
