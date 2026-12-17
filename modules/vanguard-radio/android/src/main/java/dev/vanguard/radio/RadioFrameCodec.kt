package dev.vanguard.radio

import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.EOFException
import java.io.IOException

/**
 * Four-byte big-endian length-prefixed radio frame codec.
 * The length is checked before allocating the payload buffer.
 */
internal object RadioFrameCodec {
  const val MAX_FRAME_BYTES = 24 * 1024

  fun readFrame(input: DataInputStream): ByteArray? {
    val first = input.read()
    if (first == -1) return null

    val header = ByteArray(4)
    header[0] = first.toByte()
    input.readFully(header, 1, 3)
    val length = ((header[0].toInt() and 0xff) shl 24) or
      ((header[1].toInt() and 0xff) shl 16) or
      ((header[2].toInt() and 0xff) shl 8) or
      (header[3].toInt() and 0xff)

    if (length !in 1..MAX_FRAME_BYTES) {
      throw IOException("Invalid Vanguard radio frame length: $length")
    }

    val payload = ByteArray(length)
    input.readFully(payload)
    return payload
  }

  fun writeFrame(output: DataOutputStream, payload: ByteArray) {
    require(payload.size in 1..MAX_FRAME_BYTES) {
      "Vanguard radio frame must contain 1-$MAX_FRAME_BYTES bytes"
    }
    output.writeInt(payload.size)
    output.write(payload)
    output.flush()
  }
}
