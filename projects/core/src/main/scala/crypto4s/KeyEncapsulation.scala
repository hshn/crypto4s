package crypto4s

import crypto4s.algorithm.MLKEM
import javax.crypto.KEM

final case class Encapsulated[Alg](sharedSecret: SharedSecret, encapsulation: Encapsulation[Alg])

trait KeyEncapsulation[Alg] {
  def encapsulate(key: PublicKey[Alg]): Encapsulated[Alg]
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
