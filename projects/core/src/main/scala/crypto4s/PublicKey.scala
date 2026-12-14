package crypto4s

import java.security.InvalidKeyException
import java.security.KeyFactory
import java.security.PublicKey as JPublicKey
import java.security.spec.InvalidKeySpecException
import java.security.spec.X509EncodedKeySpec
import javax.crypto.KEM

trait PublicKey[Alg] { self =>
  def encrypt[A: BlobEncoder, EncAlg](a: A)(using encrypting: Encrypting[EncAlg, PublicKey[Alg]]): Encrypted[EncAlg, A] =
    encrypting.encrypt(self, a)
  def encrypt[A: BlobEncoder, C: BlobEncoder, EncAlg](a: A, context: C)(using
    encrypting: Encrypting[EncAlg, PublicKey[Alg]]
  ): Encrypted[EncAlg, A] =
    encrypting.encrypt(self, a, context)
  def verify[A: BlobEncoder, SignAlg](a: A, signature: Signed[SignAlg, A])(using verification: Verification[SignAlg, Alg]): Boolean =
    verification.verify(key = self, a = a, signature = signature)
  def encapsulate()(using keyEncapsulation: KeyEncapsulation[Alg]): Encapsulated[Alg] = keyEncapsulation.encapsulate(self)

  def asJava: JPublicKey
}

object PublicKey {
  def RSA(key: Array[Byte]): Either[InvalidKeySpecException, PublicKey[algorithm.RSA]] = try {
    val keySpec    = new X509EncodedKeySpec(key)
    val keyFactory = KeyFactory.getInstance("RSA")
    val publicKey  = keyFactory.generatePublic(keySpec)

    Right(fromJava(publicKey))
  } catch {
    case e: InvalidKeySpecException => Left(e)
  }

  def P384(key: Array[Byte]): Either[InvalidKeySpecException, PublicKey[algorithm.P384]] = try {
    val publicKey = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(key))

    for {
      _ <- algorithm.P384.requireCurveOf(publicKey)
    } yield fromJava(publicKey)
  } catch {
    case e: InvalidKeySpecException => Left(e)
  }

  // The factory named after the parameter set rejects a key of another parameter set
  def MLKEM[K <: algorithm.MLKEM](parameterSet: K, key: Array[Byte]): Either[InvalidKeySpecException, PublicKey[K]] = try {
    val publicKey = KeyFactory.getInstance(parameterSet.parameterSet).generatePublic(new X509EncodedKeySpec(key))
    // FIPS 203 section 7.2 requires checking the key's coefficients before use. The JDK runs that check only when an encapsulator is made,
    // and encapsulation has no error channel to report it through.
    KEM.getInstance(parameterSet.parameterSet).newEncapsulator(publicKey)

    Right(fromJava(publicKey))
  } catch {
    case e: InvalidKeySpecException => Left(e)
    case e: InvalidKeyException     => Left(new InvalidKeySpecException(e))
  }

  def fromJava[Alg](key: JPublicKey): PublicKey[Alg] = JavaPublicKey(
    delegate = key
  )
}
