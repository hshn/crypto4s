package crypto4s

import crypto4s.algorithm.MLKEM1024
import crypto4s.algorithm.MLKEM512
import crypto4s.algorithm.MLKEM768
import java.security.KeyFactory
import java.security.spec.X509EncodedKeySpec
import zio.Scope
import zio.test.*

object MLKEMSpec extends ZIOSpecDefault {
  private val parameterSets = Gen.fromIterable(Seq(MLKEM512, MLKEM768, MLKEM1024))

  private val publicKeyLength: Map[algorithm.MLKEM, Int] = Map(MLKEM512 -> 822, MLKEM768 -> 1206, MLKEM1024 -> 1590)

  private val jcaName: Map[algorithm.MLKEM, String] = Map(MLKEM512 -> "ML-KEM-512", MLKEM768 -> "ML-KEM-768", MLKEM1024 -> "ML-KEM-1024")

  override def spec: Spec[TestEnvironment & Scope, Any] = suiteAll("ML-KEM") {
    test("generates a key pair of the requested parameter set") {
      check(parameterSets) { parameterSet =>
        val encoded = KeyPair.MLKEM(parameterSet).publicKey.asJava.getEncoded
        val decoded = KeyFactory.getInstance(jcaName(parameterSet)).generatePublic(new X509EncodedKeySpec(encoded))

        assertTrue(encoded.length == publicKeyLength(parameterSet), decoded.getEncoded sameElements encoded)
      }
    }
  }
}
