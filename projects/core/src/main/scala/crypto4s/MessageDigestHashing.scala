package crypto4s

import crypto4s.Hashed
import crypto4s.algorithm.*
import java.security.MessageDigest

abstract class MessageDigestHashing[Alg](algorithmName: String) extends Hashing[Alg] {
  override type Result[A] = Hashed[Alg, A]

  override def hash[A](a: A)(using BlobEncoder[A]): Hashed[Alg, A] = {
    val hash = MessageDigest
      .getInstance(algorithmName)
      .digest(a.blob.toByteArray)

    Hashed[Alg, A](hash = hash)(using this)
  }
}

private[crypto4s] object SHA1MessageDigestHashing   extends MessageDigestHashing[SHA1]("SHA-1")
private[crypto4s] object SHA256MessageDigestHashing extends MessageDigestHashing[SHA256]("SHA-256")
private[crypto4s] object SHA384MessageDigestHashing extends MessageDigestHashing[SHA384]("SHA-384")
private[crypto4s] object SHA512MessageDigestHashing extends MessageDigestHashing[SHA512]("SHA-512")
