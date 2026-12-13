package crypto4s

import crypto4s.algorithm.MLKEM
import javax.crypto.KEM

final case class Encapsulated[Alg](sharedSecret: SharedSecret, encapsulation: Encapsulation[Alg])

/** Keys read with `PublicKey.MLKEM` / `PrivateKey.MLKEM` or generated with `KeyPair.MLKEM` are of the parameter set their type names. A key
  * wrapped with `fromJava` is trusted to be, and one of another parameter set makes these methods throw `InvalidKeyException`.
  */
trait KeyEncapsulation[Alg] {
  def encapsulate(key: PublicKey[Alg]): Encapsulated[Alg]

  /** A private key other than the recipient's, or an altered encapsulation, yields a secret unrelated to the sender's rather than an error.
    */
  def decapsulate(key: PrivateKey[Alg], encapsulation: Encapsulation[Alg]): SharedSecret
}

object KeyEncapsulation {
  // Looked up by the parameter-set name so that the JDK rejects a key of another parameter set; the bare "ML-KEM" accepts any
  given mlkem[K <: MLKEM](using parameterSet: ValueOf[K]): KeyEncapsulation[K] with {
    private def kem = KEM.getInstance(parameterSet.value.parameterSet)

    override def encapsulate(key: PublicKey[K]): Encapsulated[K] = {
      val encapsulated = kem.newEncapsulator(key.asJava).encapsulate()
      Encapsulated(new SharedSecret(encapsulated.key.getEncoded), Encapsulation.unchecked(encapsulated.encapsulation))
    }

    override def decapsulate(key: PrivateKey[K], encapsulation: Encapsulation[K]): SharedSecret =
      new SharedSecret(kem.newDecapsulator(key.asJava).decapsulate(encapsulation.blob.toByteArray).getEncoded)
  }
}
