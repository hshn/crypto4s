package crypto4s.algorithm

import java.security.AlgorithmParameters
import java.security.Key
import java.security.interfaces.ECKey
import java.security.interfaces.RSAKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.InvalidKeySpecException
import java.security.spec.MGF1ParameterSpec
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource

type RSA = RSA.type
case object RSA {
  // RFC 4055 restricts an id-RSASSA-PSS key to PSS, while an RSA key here also serves RS256 and RSA-OAEP
  private[crypto4s] def isAlgorithmOf(key: Key): Boolean = key match {
    case key: RSAKey => key.getAlgorithm == "RSA"
    case _           => false
  }

  private[crypto4s] def requireAlgorithmOf(key: Key): Either[InvalidKeySpecException, Unit] =
    Either.cond(isAlgorithmOf(key), (), new InvalidKeySpecException("Expected an RSA key"))
}

type P384 = P384.type
case object P384 {
  private[crypto4s] val curveName: String = "secp384r1"

  private lazy val domain: ECParameterSpec = {
    val parameters = AlgorithmParameters.getInstance("EC")
    parameters.init(new ECGenParameterSpec(curveName))
    parameters.getParameterSpec(classOf[ECParameterSpec])
  }

  private[crypto4s] def isCurveOf(key: Key): Boolean = key match {
    case key: ECKey =>
      Option(key.getParams).exists { params =>
        params.getCurve == domain.getCurve &&
        params.getGenerator == domain.getGenerator &&
        params.getOrder == domain.getOrder &&
        params.getCofactor == domain.getCofactor
      }
    case _ => false
  }

  private[crypto4s] def requireCurveOf(key: Key): Either[InvalidKeySpecException, Unit] =
    Either.cond(isCurveOf(key), (), new InvalidKeySpecException(s"Expected a key on P-384 ($curveName)"))
}

// encryption algorithms
type RSAOAEP256 = RSAOAEP256.type
case object RSAOAEP256 {
  private[crypto4s] val transformation: String                                = "RSA/ECB/OAEPPadding"
  private[crypto4s] def oaepParameters(label: Array[Byte]): OAEPParameterSpec =
    new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, new PSource.PSpecified(label))
}

type AES = AES.type
case object AES

type AESGCM = AESGCM.type
case object AESGCM {
  private[crypto4s] val transformation: String = "AES/GCM/NoPadding"
  private[crypto4s] val ivLength: Int          = 12
  private[crypto4s] val tagLength: Int         = 128
}

type SHA1 = SHA1.type
case object SHA1

type SHA256 = SHA256.type
case object SHA256

type SHA384 = SHA384.type
case object SHA384

type SHA512 = SHA512.type
case object SHA512

// signing algorithms
type RS256 = RS256.type
case object RS256 {
  val signatureAlgorithm: String = "SHA256withRSA"
}

// RFC 7518 section 3.4: ECDSA on P-384 with SHA-384, the signature being R || S rather than DER
type ES384 = ES384.type
case object ES384 {
  val signatureAlgorithm: String = "SHA384withECDSAinP1363Format"

  // R and S are each 48 octets; the JDK left-pads a shorter even-length signature, which RFC 7518 does not allow
  private[crypto4s] val signatureLength: Int = 96

  // X.509 carries ECDSA signatures DER-encoded (RFC 5758 section 3.2), not in the R || S form JOSE uses
  private[crypto4s] val certificateSignatureAlgorithm: String = "SHA384withECDSA"
}

// mac algorithms
type HmacSHA1 = HmacSHA1.type
case object HmacSHA1

type HmacSHA256 = HmacSHA256.type
case object HmacSHA256

type HmacSHA384 = HmacSHA384.type
case object HmacSHA384

type HmacSHA512 = HmacSHA512.type
case object HmacSHA512
