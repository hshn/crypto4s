package crypto4s

import crypto4s.algorithm.*
import javax.crypto.Mac

abstract class JavaMacing[Alg](algorithmName: String) extends Macing[Alg] {
  override type Result[A] = Maced[Alg, A]

  override def mac[A](key: MacKey[Alg], a: A)(using BlobEncoder[A]): Maced[Alg, A] = {
    val m = Mac.getInstance(algorithmName)
    m.init(key.asJava)

    Maced[Alg, A](mac = m.doFinal(a.blob.toByteArray))
  }
}

private[crypto4s] object HmacSHA1JavaMacing   extends JavaMacing[HmacSHA1]("HmacSHA1")
private[crypto4s] object HmacSHA256JavaMacing extends JavaMacing[HmacSHA256]("HmacSHA256")
private[crypto4s] object HmacSHA384JavaMacing extends JavaMacing[HmacSHA384]("HmacSHA384")
private[crypto4s] object HmacSHA512JavaMacing extends JavaMacing[HmacSHA512]("HmacSHA512")
