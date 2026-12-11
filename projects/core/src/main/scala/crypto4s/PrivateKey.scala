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
  def decapsulate(encapsulation: Encapsulation[Alg])(using keyEncapsulation: KeyEncapsulation[Alg]): SharedSecret =
    keyEncapsulation.decapsulate(self, encapsulation)

  def asJava: JPrivateKey
}

object PrivateKey {
  def RSA(key: Array[Byte]): Either[InvalidKeySpecException, PrivateKey[algorithm.RSA]] = try {
    val keySpec    = new PKCS8EncodedKeySpec(key)
    val keyFactory = KeyFactory.getInstance("RSA")
    val privateKey = keyFactory.generatePrivate(keySpec)

    Right(fromJava(privateKey))
  } catch {
    case e: InvalidKeySpecException => Left(e)
  }

  def P384(key: Array[Byte]): Either[InvalidKeySpecException, PrivateKey[algorithm.P384]] = try {
    val privateKey = KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(key))

    for {
      _ <- algorithm.P384.requireCurveOf(privateKey)
    } yield fromJava(privateKey)
  } catch {
    case e: InvalidKeySpecException => Left(e)
  }

  // The factory named after the parameter set rejects a key of another parameter set
  def MLKEM[K <: algorithm.MLKEM](parameterSet: K, key: Array[Byte]): Either[InvalidKeySpecException, PrivateKey[K]] = try {
    Right(fromJava(KeyFactory.getInstance(parameterSet.parameterSet).generatePrivate(new PKCS8EncodedKeySpec(key))))
  } catch {
    case e: InvalidKeySpecException => Left(e)
    // The JDK throws this, not InvalidKeySpecException, for an algorithm identifier in the ML-KEM arc that names no parameter set
    case e: IllegalArgumentException => Left(new InvalidKeySpecException(e))
  }

  def fromJava[Alg](key: JPrivateKey): PrivateKey[Alg] = JavaPrivateKey(
    delegate = key
  )
}
