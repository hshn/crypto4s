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

  // X.509 carries ECDSA signatures DER-encoded (RFC 5758 section 3.2), not in the R || S form ES384 uses for JOSE
  given es384: CertificateSigning[ES384, P384] = key => new JcaContentSignerBuilder("SHA384withECDSA").build(key.asJava)
}
