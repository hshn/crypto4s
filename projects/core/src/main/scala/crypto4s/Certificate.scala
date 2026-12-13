package crypto4s

import java.io.ByteArrayInputStream
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.CertificateParsingException
import java.security.cert.X509Certificate
import java.time.Instant

final case class Certificate[Alg] private[crypto4s] (asJava: X509Certificate) {
  def publicKey: PublicKey[Alg]  = PublicKey.fromJava(asJava.getPublicKey)
  def subject: DistinguishedName = DistinguishedName(asJava.getSubjectX500Principal)
  def issuer: DistinguishedName  = DistinguishedName(asJava.getIssuerX500Principal)
  def notBefore: Instant         = asJava.getNotBefore.toInstant
  def notAfter: Instant          = asJava.getNotAfter.toInstant
}

object Certificate {
  def RSA(der: Array[Byte]): Either[CertificateException, Certificate[algorithm.RSA]] =
    for {
      certificate <- x509(der)
      key = certificate.getPublicKey
      _ <- Either.cond(algorithm.RSA.isAlgorithmOf(key), (), new UnexpectedCertificateKey(expected = "RSA", actual = key.getAlgorithm))
    } yield Certificate(certificate)

  def P384(der: Array[Byte]): Either[CertificateException, Certificate[algorithm.P384]] =
    for {
      certificate <- x509(der)
      key = certificate.getPublicKey
      _ <- Either.cond(algorithm.P384.isCurveOf(key), (), new UnexpectedCertificateKey(expected = "P-384", actual = key.getAlgorithm))
    } yield Certificate(certificate)

  private def x509(der: Array[Byte]): Either[CertificateException, X509Certificate] = try {
    val factory     = CertificateFactory.getInstance("X.509")
    val certificate = factory.generateCertificate(new ByteArrayInputStream(der)).asInstanceOf[X509Certificate]

    Either.cond(
      java.util.Arrays.equals(certificate.getEncoded, der),
      certificate,
      new CertificateParsingException("Expected exactly one DER-encoded certificate")
    )
  } catch {
    case e: CertificateException => Left(e)
  }
}

final class UnexpectedCertificateKey(val expected: String, val actual: String)
  extends CertificateException(s"Expected a certificate for a $expected key but got $actual")
