package crypto4s

import crypto4s.algorithm.AES
import crypto4s.algorithm.MLKEM
import crypto4s.algorithm.P384
import crypto4s.algorithm.RSA
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.StandardCharsets

trait Deserializable[A] {
  def deserialize(a: Array[Byte]): Either[DeserializationException, A]
}

object Deserializable {
  given Deserializable[Array[Byte]] with {
    override def deserialize(a: Array[Byte]): Either[DeserializationException, Array[Byte]] = Right(a)
  }
  given Deserializable[String] with {
    override def deserialize(a: Array[Byte]): Either[DeserializationException, String] =
      try Right(StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(a)).toString)
      catch case e: CharacterCodingException => Left(new DeserializationException.InvalidUtf8Bytes(e))
  }
  given Deserializable[PrivateKey[RSA]] with {
    override def deserialize(a: Array[Byte]): Either[DeserializationException, PrivateKey[RSA]] =
      PrivateKey.RSA(a).left.map(e => new DeserializationException.InvalidKeyBytes("RSA private key", e))
  }
  given p384PrivateKey: Deserializable[PrivateKey[P384]] with {
    override def deserialize(a: Array[Byte]): Either[DeserializationException, PrivateKey[P384]] =
      PrivateKey.P384(a).left.map(e => new DeserializationException.InvalidKeyBytes("P-384 private key", e))
  }
  given mlkemPrivateKey[K <: MLKEM](using parameterSet: ValueOf[K]): Deserializable[PrivateKey[K]] with {
    override def deserialize(a: Array[Byte]): Either[DeserializationException, PrivateKey[K]] =
      PrivateKey
        .MLKEM(parameterSet.value, a)
        .left
        .map(e => new DeserializationException.InvalidKeyBytes(s"${parameterSet.value.parameterSet} private key", e))
  }
  given Deserializable[SecretKey[AES]] with {
    override def deserialize(a: Array[Byte]): Either[DeserializationException, SecretKey[AES]] =
      SecretKey.AES(a).left.map(e => new DeserializationException.InvalidKeyBytes("AES secret key", e))
  }
  given Deserializable[Certificate[RSA]] with {
    override def deserialize(a: Array[Byte]): Either[DeserializationException, Certificate[RSA]] =
      Certificate.RSA(a).left.map(e => new DeserializationException.InvalidCertificateBytes("RSA certificate", e))
  }
  given p384Certificate: Deserializable[Certificate[P384]] with {
    override def deserialize(a: Array[Byte]): Either[DeserializationException, Certificate[P384]] =
      Certificate.P384(a).left.map(e => new DeserializationException.InvalidCertificateBytes("P-384 certificate", e))
  }
}

object DeserializableExtension extends DeserializableExtension
trait DeserializableExtension {
  extension (a: Array[Byte]) {
    def deserialize[A](using deserializable: Deserializable[A]): Either[DeserializationException, A] = deserializable.deserialize(a)
  }
}
