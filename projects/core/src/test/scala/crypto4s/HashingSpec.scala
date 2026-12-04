package crypto4s

import crypto4s.algorithm.SHA1
import crypto4s.algorithm.SHA256
import crypto4s.algorithm.SHA384
import crypto4s.algorithm.SHA512
import java.util.Base64
import org.bouncycastle.crypto.Digest
import org.bouncycastle.crypto.digests.SHA384Digest
import org.bouncycastle.crypto.digests.SHA512Digest
import zio.Scope
import zio.test.Gen
import zio.test.Spec
import zio.test.TestEnvironment
import zio.test.ZIOSpecDefault
import zio.test.assertTrue
import zio.test.checkAll

object HashingSpec extends ZIOSpecDefault {
  // spans several 128-byte blocks, including the 112-byte padding boundary of SHA-384/512
  private val genBytes = Gen.chunkOfBounded(0, 300)(Gen.byte).map(_.toArray)

  // independent implementation to compare against, so the expected value never comes from crypto4s itself
  private def bouncyCastleDigest(digest: Digest, input: Array[Byte]): Blob = {
    digest.update(input, 0, input.length)
    val out = new Array[Byte](digest.getDigestSize)
    digest.doFinal(out, 0)
    Blob.wrap(out)
  }

  override def spec: Spec[TestEnvironment & Scope, Any] = suiteAll("Hashing") {
    test("SHA1: String") {
      checkAll(Gen.string) { string =>
        val hash1: Hashed[SHA1, String] = string.hashed[SHA1]
        val hash2                       = (string + "a").hashed[SHA1]
        val hash3                       = string.hashed[SHA1]

        assertTrue(
          hash1.hash.length == 20,
          !hash1.verify(hash2),
          hash1.verify(hash3),
          hash1.verify(of = string),
          !hash1.verify(of = string + "a")
        )
      }
    }
    test("SHA256: String") {
      checkAll(Gen.string) { string =>
        val hash1 = string.hashed[SHA256]
        val hash2 = (string + "a").hashed[SHA256]
        val hash3 = string.hashed[SHA256]

        assertTrue(
          hash1.hash.length == 32,
          !hash1.verify(hash2),
          hash1.verify(hash3),
          hash1.verify(of = string),
          !hash1.verify(of = string + "a")
        )
      }
    }
    // FIPS 180-2 Appendix D.1 (SHA-384 Example, One-Block Message)
    test("SHA384: FIPS 180-2 test vector") {
      assertTrue(
        "abc".hashed[SHA384].hash.toHexString ==
          "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
      )
    }
    // FIPS 180-2 Appendix C.1 (SHA-512 Example, One-Block Message)
    test("SHA512: FIPS 180-2 test vector") {
      assertTrue(
        "abc".hashed[SHA512].hash.toHexString ==
          "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
      )
    }
    test("SHA384: matches BouncyCastle for any input") {
      checkAll(genBytes) { bytes =>
        assertTrue(bytes.hashed[SHA384].hash == bouncyCastleDigest(new SHA384Digest(), bytes))
      }
    }
    test("SHA512: matches BouncyCastle for any input") {
      checkAll(genBytes) { bytes =>
        assertTrue(bytes.hashed[SHA512].hash == bouncyCastleDigest(new SHA512Digest(), bytes))
      }
    }
    test("equalities") {
      val strings = for {
        str1 <- Gen.string
        str2 <- Gen.string if str1 != str2
      } yield {
        (str1, str2)
      }

      checkAll(strings) { case (str1, str2) =>
        val hash1 = str1.hashed[SHA1]
        val hash2 = str1.hashed[SHA1]
        val hash3 = str2.hashed[SHA1]

        assertTrue(
          hash1 == hash2,
          hash1 != hash3,
          hash1.## == hash2.##,
          hash1.## != hash3.##
        )
      }
    }
  }
}
