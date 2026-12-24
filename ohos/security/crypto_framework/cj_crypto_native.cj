/*
 * Copyright (c) 2025-2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

// The Cangjie API is in Beta. For details on its capabilities and limitations, please refer to the README file.

package ohos.security.crypto_framework

import ohos.ffi.safeMalloc
import std.math.numeric.BigInt
import ohos.business_exception.BusinessException

@C
struct HcfBlob {
    HcfBlob(
        let head: CPointer<UInt8>,
        let size: UIntNative
    ) {}

    init(blob: DataBlob) {
        unsafe {
            if (blob.data.size == 0) {
                this.head = CPointer<UInt8>()
                this.size = 0
            } else {
                let arr = blob.data
                this.head = safeMalloc<UInt8>(count: arr.size)
                this.size = UIntNative(arr.size)
                let cp = acquireArrayRawData(arr)
                memcpy_s(this.head, this.size, cp.pointer, this.size)
                releaseArrayRawData(cp)
            }
        }
    }

    func toDataBlob(): DataBlob {
        unsafe {
            if (this.size == 0) {
                return DataBlob([])
            } else {
                let arr = Array<UInt8>(Int64(this.size), repeat: 0)
                let cp = acquireArrayRawData(arr)
                memcpy_s(cp.pointer, UIntNative(this.size), this.head, UIntNative(this.size))
                releaseArrayRawData(cp)
                return DataBlob(arr)
            }
        }
    }

    func free(): Unit {
        unsafe {
            if (!head.isNull() && size > 0) {
                memset_s(head, size, 0, size)
            }
            LibC.free<UInt8>(head)
        }
    }
}

@C
struct CParamsSpec {
    CParamsSpec(
        let iv: HcfBlob,
        let add: HcfBlob,
        let authTag: HcfBlob
    ) {}
}

@C
struct HcfBigInteger {
    HcfBigInteger(
        let data: CPointer<UInt8>,
        let len: UInt32
    ) {}

    init(value: BigInt) {
        if (value.sign < 0) {
            throw BusinessException(17620003, "Negative BigInt is not a valid key parameter.")
        }
        let digits = value.toBytes()
        // Strip the leading 0x00 sign byte from BigInt.toBytes() two's complement encoding.
        // BigInt.toBytes() prepends a 0x00 byte when the MSB of the most significant byte is 1
        // (i.e., for all standard 2048-bit RSA moduli, 256-bit ECC/SM2 primes, etc.).
        // This extra byte causes len to become 33/257 instead of 32/256, which makes algorithms
        // with strict length checks (e.g., Ed25519) reject ~50% of valid keys.
        var effectiveSize = digits.size
        if (digits.size > 1 && digits[0] == 0) {
            effectiveSize = digits.size - 1
        }
        unsafe {
            if (effectiveSize == 0) {
                this.data = CPointer<UInt8>()
                this.len = 0
            } else {
                this.data = safeMalloc<UInt8>(count: effectiveSize)
                this.len = UInt32(effectiveSize)
                let cp = acquireArrayRawData(digits)
                // Copy starting from offset (digits.size - effectiveSize) to skip the sign byte,
                // then the data is in big-endian; reverse to get little-endian for HcfBigInteger.
                memcpy_s(this.data, UIntNative(this.len),
                    cp.pointer + (digits.size - effectiveSize), UIntNative(this.len))
                releaseArrayRawData(cp)
                // Reverse to little-endian in-place
                var i = 0
                var j = effectiveSize - 1
                while (i < j) {
                    let tmp = (this.data + Int64(i)).read()
                    (this.data + Int64(i)).write((this.data + Int64(j)).read())
                    (this.data + Int64(j)).write(tmp)
                    i++
                    j--
                }
            }
        }
    }

    func toArray(): Array<UInt8> {
        if (data.isNull()) {
            return []
        }
        let arr = Array<UInt8>(Int64(len), repeat: 0)
        unsafe {
            let cp = acquireArrayRawData(arr)
            memcpy_s(cp.pointer, UIntNative(this.len), this.data, UIntNative(this.len))
            releaseArrayRawData(cp)
        }
        arr.reverse()
        return arr
    }

    func free(): Unit {
        unsafe {
            if (!data.isNull() && len > 0) {
                memset_s(data, UIntNative(len), 0, UIntNative(len))
            }
            LibC.free(data)
        }
    }
}
