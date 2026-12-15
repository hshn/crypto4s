package crypto4s

import java.security.Key
import java.security.spec.InvalidKeySpecException

private[crypto4s] object JavaKey {
  // Keys are read back from their encoding because a provider may refuse another provider's key object:
  // the JDK's Signature rejects a P-384 key that BouncyCastle generated as "ECDSA"
  def encoded(key: Key): Either[InvalidKeySpecException, Array[Byte]] =
    Option(key)
      .flatMap(key => Option(key.getEncoded))
      .toRight(new InvalidKeySpecException("Expected a key that reveals its encoding"))
}
