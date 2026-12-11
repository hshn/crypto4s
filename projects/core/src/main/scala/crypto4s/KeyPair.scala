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

  def encapsulate()(using KeyEncapsulation[Alg]): Encapsulated[Alg]                              = publicKey.encapsulate()
  def decapsulate(encapsulation: Encapsulation[Alg])(using KeyEncapsulation[Alg]): SharedSecret = privateKey.decapsulate(encapsulation)
}

object KeyPair {
  def RSA(
    keySize: Int = 3072
  ): KeyPair[algorithm.RSA] = {
    val keyGen = KeyPairGenerator.getInstance("RSA")
    keyGen.initialize(keySize)

    val keyPair = keyGen.generateKeyPair()

    fromJava(keyPair)
  }

  def P384(): KeyPair[algorithm.P384] = {
    val keyGen = KeyPairGenerator.getInstance("EC")
    keyGen.initialize(new ECGenParameterSpec(algorithm.P384.curveName))

    fromJava(keyGen.generateKeyPair())
  }

  // Looking the generator up by the parameter-set name, not the bare "ML-KEM", is what fixes the parameter set
  def MLKEM[K <: algorithm.MLKEM](parameterSet: K): KeyPair[K] =
    fromJava(KeyPairGenerator.getInstance(parameterSet.parameterSet).generateKeyPair())

  def fromJava[Alg](
    keyPair: JKeyPair
  ): KeyPair[Alg] = KeyPair(
    privateKey = PrivateKey.fromJava(keyPair.getPrivate),
    publicKey = PublicKey.fromJava(keyPair.getPublic)
  )
}
