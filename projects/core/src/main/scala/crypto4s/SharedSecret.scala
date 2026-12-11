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
  override def hashCode(): Int  = java.util.Arrays.hashCode(bytes)
  override def toString: String = "SharedSecret(<redacted>)"
}
