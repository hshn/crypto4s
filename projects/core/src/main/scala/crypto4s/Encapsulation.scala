package crypto4s

final class Encapsulation[Alg] private (val blob: Blob) {
  override def equals(obj: Any): Boolean = obj match {
    case other: Encapsulation[?] => blob == other.blob
    case _                       => false
  }
  override def hashCode(): Int  = blob.hashCode()
  override def toString: String = s"Encapsulation($blob)"
}

object Encapsulation {

  /** Checks the length here, so that decapsulating with a key of this parameter set cannot fail: a wrong length is the only encapsulation
    * ML-KEM decapsulation rejects; any other bytes decapsulate to a secret unrelated to the sender's (implicit rejection).
    */
  def apply[K <: algorithm.MLKEM](parameterSet: K, bytes: Array[Byte]): Either[IllegalArgumentException, Encapsulation[K]] =
    Either.cond(
      bytes.length == parameterSet.encapsulationLength,
      new Encapsulation(Blob(bytes)),
      new IllegalArgumentException(
        s"${parameterSet.parameterSet} encapsulation must be ${parameterSet.encapsulationLength} bytes, got ${bytes.length}"
      )
    )

  private[crypto4s] def unchecked[Alg](bytes: Array[Byte]): Encapsulation[Alg] = new Encapsulation(Blob.wrap(bytes))
}
