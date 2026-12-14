package crypto4s

import crypto4s.algorithm.AES
import crypto4s.algorithm.AESGCM
import crypto4s.algorithm.MLKEM
import crypto4s.algorithm.MLKEMAESGCM
import crypto4s.algorithm.RSA
import crypto4s.algorithm.RSAOAEP256
import java.security.interfaces.RSAKey
import javax.crypto.BadPaddingException
import javax.crypto.Cipher
import javax.crypto.IllegalBlockSizeException
import javax.crypto.spec.GCMParameterSpec

trait Decrypting[Alg, Key] {

  /** Decrypts `data` that was encrypted bound to `context`. Fails when the context differs from the one used to encrypt. An empty context
    * is the same as no context.
    */
  def decrypt(key: Key, data: Array[Byte], context: Array[Byte]): Either[DecryptionException, Array[Byte]]
  def decrypt(key: Key, data: Array[Byte]): Either[DecryptionException, Array[Byte]] = decrypt(key, data, Array.emptyByteArray)
  def decrypt[A, C](key: Key, encrypted: Encrypted[Alg, A], context: C)(using
    deserializable: Deserializable[A],
    contextEncoder: BlobEncoder[C]
  ): Either[Decrypting.Error, A] =
    decrypt(key, encrypted.blob.toByteArray, contextEncoder.encode(context).toByteArray).flatMap(deserializable.deserialize)
  def decrypt[A](key: Key, encrypted: Encrypted[Alg, A])(using
    deserializable: Deserializable[A]
  ): Either[Decrypting.Error, A] =
    decrypt(key, encrypted.blob.toByteArray).flatMap(deserializable.deserialize)
}

object Decrypting {

  /** Why an [[Encrypted]] value could not be turned back into its plaintext type. */
  type Error = DecryptionException | DeserializationException

  given Decrypting[AESGCM, SecretKey[AES]] with {
    override def decrypt(key: SecretKey[AES], data: Array[Byte], context: Array[Byte]): Either[DecryptionException, Array[Byte]] = {
      val minLength = AESGCM.ivLength + AESGCM.tagLength / 8
      if (data.length < minLength)
        Left(new DecryptionException.InvalidCiphertext(s"Ciphertext too short: ${data.length} bytes, minimum $minLength"))
      else
        try {
          val iv         = data.take(AESGCM.ivLength)
          val ciphertext = data.drop(AESGCM.ivLength)
          val cipher     = Cipher.getInstance(AESGCM.transformation)
          cipher.init(Cipher.DECRYPT_MODE, key.asJava, new GCMParameterSpec(AESGCM.tagLength, iv))
          cipher.updateAAD(context)
          Right(cipher.doFinal(ciphertext))
        } catch {
          case e: BadPaddingException => Left(new DecryptionException.AuthenticationFailed(e))
        }
    }
  }

  given mlkemAESGCM[K <: MLKEM](using
    parameterSet: ValueOf[K],
    keyEncapsulation: KeyEncapsulation[K]
  ): Decrypting[MLKEMAESGCM, PrivateKey[K]] with {
    override def decrypt(key: PrivateKey[K], data: Array[Byte], context: Array[Byte]): Either[DecryptionException, Array[Byte]] = {
      val (head, ciphertext) = data.splitAt(parameterSet.value.encapsulationLength)

      for {
        encapsulation <- Encapsulation(parameterSet.value, head).left.map { e =>
          new DecryptionException.InvalidCiphertext(s"Ciphertext is shorter than the encapsulation: ${data.length} bytes", e)
        }
        sharedSecret = keyEncapsulation.decapsulate(key, encapsulation)
        plaintext <- summon[Decrypting[AESGCM, SecretKey[AES]]].decrypt(sharedSecret.toAESKey, ciphertext, context)
      } yield plaintext
    }
  }

  given Decrypting[RSAOAEP256, PrivateKey[RSA]] with {
    override def decrypt(key: PrivateKey[RSA], data: Array[Byte], context: Array[Byte]): Either[DecryptionException, Array[Byte]] =
      modulusLength(key) match {
        case Some(length) if data.length != length =>
          Left(new DecryptionException.InvalidCiphertext(s"Ciphertext must be $length bytes, got ${data.length}"))
        case _ =>
          try {
            val cipher = Cipher.getInstance(RSAOAEP256.transformation)
            cipher.init(Cipher.DECRYPT_MODE, key.asJava, RSAOAEP256.oaepParameters(label = context))
            Right(cipher.doFinal(data))
          } catch {
            case e: IllegalBlockSizeException => Left(new DecryptionException.InvalidCiphertext("Ciphertext is longer than the key", e))
            case e: BadPaddingException       => Left(new DecryptionException.AuthenticationFailed(e))
          }
      }

    // RFC 8017 7.1.2 requires an OAEP ciphertext to be exactly as long as the modulus. A key that hides its modulus (e.g. one held in an HSM)
    // leaves the check to the provider.
    private def modulusLength(key: PrivateKey[RSA]): Option[Int] = key.asJava match {
      case rsa: RSAKey => Some((rsa.getModulus.bitLength + 7) / 8)
      case _           => None
    }
  }
}
