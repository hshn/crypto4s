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
    RSA(KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(key)))
  } catch {
    case e: InvalidKeySpecException => Left(e)
  }

  def RSA(key: JPublicKey): Either[InvalidKeySpecException, PublicKey[algorithm.RSA]] =
    for {
      _ <- algorithm.RSA.requireAlgorithmOf(key)
    } yield JavaPublicKey(key)

  def P384(key: Array[Byte]): Either[InvalidKeySpecException, PublicKey[algorithm.P384]] = try {
    P384(KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(key)))
  } catch {
    case e: InvalidKeySpecException => Left(e)
  }

  def P384(key: JPublicKey): Either[InvalidKeySpecException, PublicKey[algorithm.P384]] =
    for {
      _ <- algorithm.P384.requireCurveOf(key)
    } yield JavaPublicKey(key)

  @deprecated("Use PublicKey.RSA or PublicKey.P384, which check the key's algorithm", since = "0.9.0")
  def fromJava[Alg](key: JPublicKey): PublicKey[Alg] = JavaPublicKey(
    delegate = key
  )
}
