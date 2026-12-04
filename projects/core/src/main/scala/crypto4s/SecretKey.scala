package crypto4s

import javax.crypto.KeyGenerator
import javax.crypto.SecretKey as JSecretKey
import javax.crypto.spec.SecretKeySpec

trait SecretKey[Alg] { self =>
  def encrypt[A: BlobEncoder, EncAlg](a: A)(using encrypting: Encrypting[EncAlg, SecretKey[Alg]]): Encrypted[EncAlg, A] =
    encrypting.encrypt(self, a)
  def encrypt[A: BlobEncoder, C: BlobEncoder, EncAlg](a: A, context: C)(using
    encrypting: Encrypting[EncAlg, SecretKey[Alg]]
  ): Encrypted[EncAlg, A] =
    encrypting.encrypt(self, a, context)
  def decrypt[A: Deserializable, EncAlg](encrypted: Encrypted[EncAlg, A])(using
    decrypting: Decrypting[EncAlg, SecretKey[Alg]]
  ): Either[DecryptionException | DeserializationException, A] =
    decrypting.decrypt(self, encrypted)
  def decrypt[A: Deserializable, C: BlobEncoder, EncAlg](encrypted: Encrypted[EncAlg, A], context: C)(using
    decrypting: Decrypting[EncAlg, SecretKey[Alg]]
  ): Either[DecryptionException | DeserializationException, A] =
    decrypting.decrypt(self, encrypted, context)

  def asJava: JSecretKey
}

object SecretKey {
  private val validAESKeyLengths = Set(16, 24, 32)

  def AES(size: Int = 256): SecretKey[algorithm.AES] = {
    val keyGen = KeyGenerator.getInstance("AES")
    keyGen.init(size)
    val key = keyGen.generateKey()

    fromJava(key)
  }

  def AES(key: Array[Byte]): Either[IllegalArgumentException, SecretKey[algorithm.AES]] = {
    if (!validAESKeyLengths.contains(key.length))
      Left(new IllegalArgumentException(s"Invalid AES key length: ${key.length} bytes (must be 16, 24, or 32)"))
    else
      try {
        Right(fromJava(new SecretKeySpec(key, "AES")))
      } catch {
        case e: IllegalArgumentException => Left(e)
      }
  }

  def fromJava[Alg](key: JSecretKey): SecretKey[Alg] = JavaSecretKey(
    delegate = key
  )
}
