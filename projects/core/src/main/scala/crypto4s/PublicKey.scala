package crypto4s

import java.security.KeyFactory
import java.security.PublicKey as JPublicKey
import java.security.spec.InvalidKeySpecException
import java.security.spec.X509EncodedKeySpec

trait PublicKey[Alg] { self =>
  def encrypt[A: BlobEncoder, EncAlg](a: A)(using encrypting: Encrypting[EncAlg, PublicKey[Alg]]): Encrypted[EncAlg, A] =
    encrypting.encrypt(self, a)
  def encrypt[A: BlobEncoder, C: BlobEncoder, EncAlg](a: A, context: C)(using
    encrypting: Encrypting[EncAlg, PublicKey[Alg]]
  ): Encrypted[EncAlg, A] =
    encrypting.encrypt(self, a, context)
  def verify[A: BlobEncoder, SignAlg](a: A, signature: Signed[SignAlg, A])(using verification: Verification[SignAlg, Alg]): Boolean =
    verification.verify(key = self, a = a, signature = signature)

  def asJava: JPublicKey
}

object PublicKey {
  def RSA(key: Array[Byte]): Either[InvalidKeySpecException, PublicKey[algorithm.RSA]] = try {
    val publicKey = KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(key))

    for {
      _ <- algorithm.RSA.requireAlgorithmOf(publicKey)
    } yield JavaPublicKey(publicKey)
  } catch {
    case e: InvalidKeySpecException => Left(e)
  }

  def RSA(key: JPublicKey): Either[InvalidKeySpecException, PublicKey[algorithm.RSA]] =
    JavaKey.encoded(key).flatMap(RSA(_))

  def P384(key: Array[Byte]): Either[InvalidKeySpecException, PublicKey[algorithm.P384]] = try {
    val publicKey = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(key))

    for {
      _ <- algorithm.P384.requireCurveOf(publicKey)
    } yield JavaPublicKey(publicKey)
  } catch {
    case e: InvalidKeySpecException => Left(e)
  }

  def P384(key: JPublicKey): Either[InvalidKeySpecException, PublicKey[algorithm.P384]] =
    JavaKey.encoded(key).flatMap(P384(_))

  @deprecated("Use PublicKey.RSA or PublicKey.P384, which check the key's algorithm", since = "0.9.0")
  def fromJava[Alg](key: JPublicKey): PublicKey[Alg] = JavaPublicKey(
    delegate = key
  )
}
