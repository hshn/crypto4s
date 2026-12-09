package crypto4s

import crypto4s.algorithm.ES384
import crypto4s.algorithm.P384
import crypto4s.algorithm.RS256
import crypto4s.algorithm.RSA
import org.bouncycastle.operator.ContentSigner
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder

trait CertificateSigning[SignAlg, KeyAlg] {
  def contentSigner(key: PrivateKey[KeyAlg]): ContentSigner
}

object CertificateSigning {
  given CertificateSigning[RS256, RSA] = key => new JcaContentSignerBuilder(RS256.signatureAlgorithm).build(key.asJava)

  given es384: CertificateSigning[ES384, P384] =
    key => new JcaContentSignerBuilder(ES384.certificateSignatureAlgorithm).build(key.asJava)
}
