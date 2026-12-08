package crypto4s

import crypto4s.algorithm.ES384
import crypto4s.algorithm.P384
import crypto4s.algorithm.RS256
import crypto4s.algorithm.RSA
import java.security.Signature

trait Verification[Alg, KeyAlg] {
  def verify(key: PublicKey[KeyAlg], data: Array[Byte], signature: Array[Byte]): Boolean
  def verify[A: BlobEncoder](key: PublicKey[KeyAlg], a: A, signature: Signed[Alg, A]): Boolean =
    verify(key, a.blob.toByteArray, signature.underlying.toByteArray)
}

object Verification {
  given Verification[RS256, RSA] with {
    override def verify(key: PublicKey[RSA], data: Array[Byte], signature: Array[Byte]): Boolean = {
      val verifier = Signature.getInstance(RS256.signatureAlgorithm)
      verifier.initVerify(key.asJava)
      verifier.update(data)
      verifier.verify(signature)
    }
  }

  given es384: Verification[ES384, P384] with {
    override def verify(key: PublicKey[P384], data: Array[Byte], signature: Array[Byte]): Boolean =
      signature.length == ES384.signatureLength && {
        val verifier = Signature.getInstance(ES384.signatureAlgorithm)
        verifier.initVerify(key.asJava)
        verifier.update(data)
        verifier.verify(signature)
      }
  }
}
