package crypto4s

import java.security.MessageDigest
import javax.crypto.spec.SecretKeySpec

final class SharedSecret private[crypto4s] (private val bytes: Array[Byte]) {
  def toByteArray: Array[Byte] = bytes.clone()

  // FIPS 203 section 3.3 allows the 32-byte shared secret to be used directly as a symmetric key
  def toAESKey: SecretKey[algorithm.AES] = SecretKey.fromJava(new SecretKeySpec(bytes, "AES"))

  override def equals(obj: Any): Boolean = obj match {
    case other: SharedSecret => MessageDigest.isEqual(bytes, other.bytes)
    case _                   => false
  }
  // A hash computed from the bytes would carry 32 bits of the secret into whatever reads it
  override def hashCode(): Int  = 0
  override def toString: String = "SharedSecret(<redacted>)"
}
