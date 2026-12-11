package crypto4s.algorithm

import java.security.AlgorithmParameters
import java.security.Key
import java.security.interfaces.ECKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.InvalidKeySpecException
import java.security.spec.MGF1ParameterSpec
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource

type RSA = RSA.type
case object RSA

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
      val params = key.getParams
      params.getCurve == domain.getCurve &&
      params.getGenerator == domain.getGenerator &&
      params.getOrder == domain.getOrder &&
      params.getCofactor == domain.getCofactor
    case _ => false
  }

  private[crypto4s] def requireCurveOf(key: Key): Either[InvalidKeySpecException, Unit] =
    Either.cond(isCurveOf(key), (), new InvalidKeySpecException(s"Expected a key on P-384 ($curveName)"))
}

// FIPS 203 key encapsulation. Each parameter set has its own OID, key sizes and encapsulation size, so a key of one cannot be used as
// another.
sealed trait MLKEM {
  private[crypto4s] def parameterSet: String
  private[crypto4s] def encapsulationLength: Int
}

type MLKEM512 = MLKEM512.type
case object MLKEM512 extends MLKEM {
  private[crypto4s] val parameterSet: String     = "ML-KEM-512"
  private[crypto4s] val encapsulationLength: Int = 768
}

type MLKEM768 = MLKEM768.type
case object MLKEM768 extends MLKEM {
  private[crypto4s] val parameterSet: String     = "ML-KEM-768"
  private[crypto4s] val encapsulationLength: Int = 1088
}

type MLKEM1024 = MLKEM1024.type
case object MLKEM1024 extends MLKEM {
  private[crypto4s] val parameterSet: String     = "ML-KEM-1024"
  private[crypto4s] val encapsulationLength: Int = 1568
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

// The ciphertext is the ML-KEM encapsulation followed by AES-GCM output keyed by the shared secret
type MLKEMAESGCM = MLKEMAESGCM.type
case object MLKEMAESGCM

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
