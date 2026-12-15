package crypto4s

import java.security.KeyFactory
import java.security.PrivateKey as JPrivateKey
import java.security.spec.InvalidKeySpecException
import java.security.spec.PKCS8EncodedKeySpec

trait PrivateKey[Alg] { self =>
  def decrypt[A: Deserializable, EncAlg](encrypted: Encrypted[EncAlg, A])(using
    decrypting: Decrypting[EncAlg, PrivateKey[Alg]]
  ): Either[Decrypting.Error, A] =
    decrypting.decrypt(self, encrypted)
  def decrypt[A: Deserializable, C: BlobEncoder, EncAlg](encrypted: Encrypted[EncAlg, A], context: C)(using
    decrypting: Decrypting[EncAlg, PrivateKey[Alg]]
  ): Either[Decrypting.Error, A] =
    decrypting.decrypt(self, encrypted, context)
  def sign[A: BlobEncoder, SignAlg](a: A)(using signing: Signing[SignAlg, Alg]): Signed[SignAlg, A] = signing.sign[A](key = self, a = a)

  def asJava: JPrivateKey
}

object PrivateKey {
  def RSA(key: Array[Byte]): Either[InvalidKeySpecException, PrivateKey[algorithm.RSA]] = try {
    val privateKey = KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(key))

    for {
      _ <- algorithm.RSA.requireAlgorithmOf(privateKey)
    } yield JavaPrivateKey(privateKey)
  } catch {
    case e: InvalidKeySpecException => Left(e)
  }

  def RSA(key: JPrivateKey): Either[InvalidKeySpecException, PrivateKey[algorithm.RSA]] =
    JavaKey.encoded(key).flatMap(RSA(_))

  def P384(key: Array[Byte]): Either[InvalidKeySpecException, PrivateKey[algorithm.P384]] = try {
    val privateKey = KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(key))

    for {
      _ <- algorithm.P384.requireCurveOf(privateKey)
    } yield JavaPrivateKey(privateKey)
  } catch {
    case e: InvalidKeySpecException => Left(e)
  }

  def P384(key: JPrivateKey): Either[InvalidKeySpecException, PrivateKey[algorithm.P384]] =
    JavaKey.encoded(key).flatMap(P384(_))

  @deprecated("Use PrivateKey.RSA or PrivateKey.P384, which check the key's algorithm", since = "0.9.0")
  def fromJava[Alg](key: JPrivateKey): PrivateKey[Alg] = JavaPrivateKey(
    delegate = key
  )
}
