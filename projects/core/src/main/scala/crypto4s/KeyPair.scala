package crypto4s

import java.security.KeyPair as JKeyPair
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec

case class KeyPair[Alg](
  privateKey: PrivateKey[Alg],
  publicKey: PublicKey[Alg]
) {
  def encrypt[A: BlobEncoder, EncAlg](a: A)(using Encrypting[EncAlg, PublicKey[Alg]]): Encrypted[EncAlg, A] = publicKey.encrypt(a)
  def decrypt[A: Deserializable, EncAlg](encrypted: Encrypted[EncAlg, A])(using
    Decrypting[EncAlg, PrivateKey[Alg]]
  ): Either[Decrypting.Error, A] =
    privateKey.decrypt(encrypted)
  def encrypt[A: BlobEncoder, C: BlobEncoder, EncAlg](a: A, context: C)(using Encrypting[EncAlg, PublicKey[Alg]]): Encrypted[EncAlg, A] =
    publicKey.encrypt(a, context)
  def decrypt[A: Deserializable, C: BlobEncoder, EncAlg](encrypted: Encrypted[EncAlg, A], context: C)(using
    Decrypting[EncAlg, PrivateKey[Alg]]
  ): Either[Decrypting.Error, A] =
    privateKey.decrypt(encrypted, context)

  def sign[A: BlobEncoder, SignAlg](a: A)(using Signing[SignAlg, Alg]): Signed[SignAlg, A]                            = privateKey.sign(a)
  def verify[A: BlobEncoder, SignAlg](a: A, signature: Signed[SignAlg, A])(using Verification[SignAlg, Alg]): Boolean =
    publicKey.verify(a, signature)
}

object KeyPair {
  def RSA(
    keySize: Int = 3072
  ): KeyPair[algorithm.RSA] = {
    val keyGen = KeyPairGenerator.getInstance("RSA")
    keyGen.initialize(keySize)

    generated(keyGen.generateKeyPair())
  }

  def P384(): KeyPair[algorithm.P384] = {
    val keyGen = KeyPairGenerator.getInstance("EC")
    keyGen.initialize(new ECGenParameterSpec(algorithm.P384.curveName))

    generated(keyGen.generateKeyPair())
  }

  // A generator initialized for Alg yields an Alg key, so there is nothing to check
  private def generated[Alg](keyPair: JKeyPair): KeyPair[Alg] = KeyPair(
    privateKey = JavaPrivateKey(keyPair.getPrivate),
    publicKey = JavaPublicKey(keyPair.getPublic)
  )

  @deprecated(
    "Build KeyPair(privateKey, publicKey) from PrivateKey.RSA and PublicKey.RSA, or their P384 counterparts, which check the key's algorithm",
    since = "0.9.0"
  )
  def fromJava[Alg](
    keyPair: JKeyPair
  ): KeyPair[Alg] = generated(keyPair)
}
