/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

import ohos.ffi.{RemoteDataLite, releaseFFIData, safeMalloc}
import ohos.labels.APILevel

foreign {
    func FfiOHOSSymKeyGetAlgName(id: Int64, errCode: CPointer<Int32>): CString

    func FfiOHOSSymKeyGetFormat(id: Int64, errCode: CPointer<Int32>): CString

    func FfiOHOSSymKeyGetEncoded(id: Int64, res: CPointer<HcfBlob>): Int32

    func FfiOHOSClearMem(id: Int64): Unit

    func FfiOHOSSymKeyGetHcfKey(id: Int64): CPointer<Unit>
}

/**
 * Provides APIs for symmetric key operations.
 * Its objects need to be passed to init of the Cipher instance in symmetric encryption and decryption.
 */
@!APILevel[
    since: "22",
    syscap: "SystemCapability.Security.CryptoFramework.Key.SymKey"
]
public class SymKey <: RemoteDataLite & Key {
    private let _algName: String

    init(id: Int64, algName: String) {
        super(id)
        _algName = algName
    }

    ~init() {
        releaseFFIData(myDataId)
    }

    func getKey(): CPointer<Unit> {
        unsafe {
            return FfiOHOSSymKeyGetHcfKey(getID())
        }
    }

    /**
     * Indicates the algorithm name of the key object. This parameter contains the key length if the key is a symmetric
     * key.
     *
     * @returns { String } algName representation of the Result.
     */
    @!APILevel[
        since: "22",
        syscap: "SystemCapability.Security.CryptoFramework.Key.SymKey"
    ]
    public prop algName: String {
        get() {
            return _algName
        }
    }

    /**
     * Indicates the format of the key object.
     *
     * @returns { String } format representation of the Result.
     */
    @!APILevel[
        since: "22",
        syscap: "SystemCapability.Security.CryptoFramework.Key.SymKey"
    ]
    public prop format: String {
        get() {
            unsafe {
                var errCode: Int32 = 0
                let cstr = FfiOHOSSymKeyGetFormat(getID(), inout errCode)
                // if free cstr, maybe double free. Please modify after testing.
                checkAndThrow(errCode)
                return cstr.toString()
            }
        }
    }

    /**
     * Encode the key object to binary data.
     * The key can be a symmetric key, public key, or private key.
     * The public key must be in DER encoding format and comply with the ASN.1 syntax and X.509 specifications.
     * The private key must be in DER encoding format and comply with the ASN.1 syntax and PKCS#8 specifications.
     *
     * @returns { DataBlob } the binary data of the key object.
     * @throws { BusinessException } 801 - this operation is not supported.
     * @throws { BusinessException } 17620001 - memory operation failed.
     * @throws { BusinessException } 17630001 - crypto operation error.
     */
    @!APILevel[
        since: "22",
        syscap: "SystemCapability.Security.CryptoFramework.Key.SymKey",
        throwexception: true
    ]
    public func getEncoded(): DataBlob {
        unsafe {
            let cp: CPointer<HcfBlob> = safeMalloc<HcfBlob>(count: 1)
            cp.write(HcfBlob(CPointer<UInt8>(), 0))
            try {
                let errCode = FfiOHOSSymKeyGetEncoded(getID(), cp)
                checkAndThrow(errCode)
                let blob = cp.read().toDataBlob()
                return blob
            } finally {
                cp.read().free()
                LibC.free(cp)
            }
        }
    }

    /**
     * Clears the keys in the memory. This API returns the result synchronously.
     * You are advised to use this API when symmetric key instances are no longer used.
     */
    @!APILevel[
        since: "22",
        syscap: "SystemCapability.Security.CryptoFramework.Key.SymKey"
    ]
    public func clearMem(): Unit {
        unsafe {
            FfiOHOSClearMem(getID())
        }
    }

}
