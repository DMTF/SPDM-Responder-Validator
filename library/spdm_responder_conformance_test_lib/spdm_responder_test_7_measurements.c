/**
 *  Copyright Notice:
 *  Copyright 2021-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/SPDM-Responder-Validator/blob/main/LICENSE.md
 **/

#include "spdm_responder_test.h"

#pragma pack(1)
typedef struct {
    uint8_t version;
    uint32_t rsp_cap_flags;
    uint32_t hash_algo;
    uint32_t hash_size;
    uint32_t asym_algo;
    uint32_t pqc_asym_algo;
    uint32_t signature_size;
    uint8_t slot_mask;
    uint8_t reserved[2];
    uint32_t session_id;
    uint8_t measurement_summary_hash[LIBSPDM_MAX_HASH_SIZE];
} spdm_measurements_test_buffer_t;
#pragma pack()

#pragma pack(1)
typedef struct {
    spdm_message_header_t header;
    /* param1 == Attributes
     * param2 == measurement_operation*/
    uint8_t nonce[32];
    uint8_t slot_id_param;
    uint8_t requester_context[SPDM_REQ_CONTEXT_SIZE];
} spdm_get_measurements_request_13_t;
#pragma pack()

static uint8_t m_cert_chain_buffer[LIBSPDM_MAX_CERT_CHAIN_SIZE];
static size_t m_cert_chain_buffer_size;

/* Builds a GET_MEASUREMENTS request for negotiated version 1.0~1.4.
 * For version 1.3+, Context is always present at offset (4 + NL + SL) -- Table 55 --
 * so it cannot be placed via a single fixed-layout struct when Nonce/SlotIDParam
 * are omitted (no signature requested). */
static size_t spdm_test_case_measurements_build_request (uint8_t version, uint8_t param1,
                                                         uint8_t param2, uint8_t slot_id,
                                                         const uint8_t *requester_context,
                                                         void *spdm_request_buffer)
{
    spdm_get_measurements_request_t *request;
    spdm_get_measurements_request_13_t *request_13;
    size_t request_size;
    bool generate_signature;

    generate_signature =
        ((param1 & SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE) != 0);

    libspdm_zero_mem (spdm_request_buffer, sizeof(spdm_get_measurements_request_13_t));

    if (version <= SPDM_MESSAGE_VERSION_12) {
        request = spdm_request_buffer;
        request->header.spdm_version = version;
        request->header.request_response_code = SPDM_GET_MEASUREMENTS;
        request->header.param1 = param1;
        request->header.param2 = param2;
        /* ignore request->nonce */
        request->slot_id_param = slot_id;
        if (generate_signature) {
            if (version == SPDM_MESSAGE_VERSION_10) {
                request_size = offsetof(spdm_get_measurements_request_t, slot_id_param);
            } else {
                request_size = sizeof(spdm_get_measurements_request_t);
            }
        } else {
            request_size = offsetof(spdm_get_measurements_request_t, nonce);
        }
    } else {
        request_13 = spdm_request_buffer;
        request_13->header.spdm_version = version;
        request_13->header.request_response_code = SPDM_GET_MEASUREMENTS;
        request_13->header.param1 = param1;
        request_13->header.param2 = param2;
        if (generate_signature) {
            /* ignore request_13->nonce */
            request_13->slot_id_param = slot_id;
            libspdm_copy_mem (request_13->requester_context, SPDM_REQ_CONTEXT_SIZE,
                              requester_context, SPDM_REQ_CONTEXT_SIZE);
            request_size = sizeof(spdm_get_measurements_request_13_t);
        } else {
            libspdm_copy_mem ((uint8_t *)spdm_request_buffer + sizeof(spdm_message_header_t),
                              SPDM_REQ_CONTEXT_SIZE, requester_context, SPDM_REQ_CONTEXT_SIZE);
            request_size = sizeof(spdm_message_header_t) + SPDM_REQ_CONTEXT_SIZE;
        }
    }

    return request_size;
}

bool spdm_test_case_measurements_setup_vca_challenge_session (void *test_context, bool need_session,
                                                              size_t spdm_version_count,
                                                              spdm_version_number_t *spdm_version)
{
    spdm_test_context_t *spdm_test_context;
    void *spdm_context;
    spdm_version_number_t version;
    libspdm_return_t status;
    libspdm_data_parameter_t parameter;
    size_t data_size;
    uint32_t data32;
    uint16_t data16;
    uint8_t data8;
    spdm_measurements_test_buffer_t *test_buffer;
    uint8_t slot_id;
    uint8_t meas_slot_mask;
    uint8_t challenge_slot_mask;
    uint8_t key_ex_slot_mask;
    uint8_t cert_slot_mask;
    uint8_t key_ex_slot_id;

    spdm_test_context = test_context;
    spdm_context = spdm_test_context->spdm_context;

    libspdm_zero_mem(&parameter, sizeof(parameter));

    if (spdm_version_count != 0) {
        parameter.location = LIBSPDM_DATA_LOCATION_LOCAL;
        libspdm_set_data(spdm_context, LIBSPDM_DATA_SPDM_VERSION, &parameter,
                         spdm_version, sizeof(spdm_version_number_t) * spdm_version_count);
    }

    data32 = SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP |
             SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHAL_CAP |
             SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCRYPT_CAP |
             SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MAC_CAP |
             SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP |
             SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCAP_CAP |
             SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HBEAT_CAP |
             SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_UPD_CAP |
             SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP |
             SPDM_GET_CAPABILITIES_REQUEST_FLAGS_LARGE_RESP_CAP;
    libspdm_set_data(spdm_context, LIBSPDM_DATA_CAPABILITY_FLAGS, &parameter,
                     &data32, sizeof(data32));

    data8 = SPDM_MEASUREMENT_SPECIFICATION_DMTF;
    libspdm_set_data(spdm_context, LIBSPDM_DATA_MEASUREMENT_SPEC, &parameter,
                     &data8, sizeof(data8));
    data32 = SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_2048 |
             SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSAPSS_2048 |
             SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_3072 |
             SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSAPSS_3072 |
             SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256 |
             SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_4096 |
             SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSAPSS_4096 |
             SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P384 |
             SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P521 |
             SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_SM2_ECC_SM2_P256 |
             SPDM_ALGORITHMS_BASE_ASYM_ALGO_EDDSA_ED25519 |
             SPDM_ALGORITHMS_BASE_ASYM_ALGO_EDDSA_ED448;
    libspdm_set_data(spdm_context, LIBSPDM_DATA_BASE_ASYM_ALGO, &parameter,
                     &data32, sizeof(data32));
    data32 = SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_256 |
             SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_384 |
             SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_512 |
             SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA3_256 |
             SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA3_384 |
             SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA3_512 |
             SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SM3_256;
    libspdm_set_data(spdm_context, LIBSPDM_DATA_BASE_HASH_ALGO, &parameter,
                     &data32, sizeof(data32));
    data16 = SPDM_ALGORITHMS_DHE_NAMED_GROUP_FFDHE_2048 |
             SPDM_ALGORITHMS_DHE_NAMED_GROUP_FFDHE_3072 |
             SPDM_ALGORITHMS_DHE_NAMED_GROUP_FFDHE_4096 |
             SPDM_ALGORITHMS_DHE_NAMED_GROUP_SECP_256_R1 |
             SPDM_ALGORITHMS_DHE_NAMED_GROUP_SECP_384_R1 |
             SPDM_ALGORITHMS_DHE_NAMED_GROUP_SECP_521_R1 |
             SPDM_ALGORITHMS_DHE_NAMED_GROUP_SM2_P256;
    libspdm_set_data(spdm_context, LIBSPDM_DATA_DHE_NAME_GROUP, &parameter,
                     &data16, sizeof(data16));
    data16 = SPDM_ALGORITHMS_AEAD_CIPHER_SUITE_AES_128_GCM |
             SPDM_ALGORITHMS_AEAD_CIPHER_SUITE_AES_256_GCM |
             SPDM_ALGORITHMS_AEAD_CIPHER_SUITE_CHACHA20_POLY1305 |
             SPDM_ALGORITHMS_AEAD_CIPHER_SUITE_AEAD_SM4_GCM;
    libspdm_set_data(spdm_context, LIBSPDM_DATA_AEAD_CIPHER_SUITE, &parameter,
                     &data16, sizeof(data16));
    data16 = SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_2048 |
             SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSAPSS_2048 |
             SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_3072 |
             SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSAPSS_3072 |
             SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256 |
             SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_4096 |
             SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSAPSS_4096 |
             SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P384 |
             SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P521 |
             SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_SM2_ECC_SM2_P256 |
             SPDM_ALGORITHMS_BASE_ASYM_ALGO_EDDSA_ED25519 |
             SPDM_ALGORITHMS_BASE_ASYM_ALGO_EDDSA_ED448;
    libspdm_set_data(spdm_context, LIBSPDM_DATA_REQ_BASE_ASYM_ALG, &parameter,
                     &data16, sizeof(data16));
    data16 = SPDM_ALGORITHMS_KEY_SCHEDULE_SPDM;
    libspdm_set_data(spdm_context, LIBSPDM_DATA_KEY_SCHEDULE, &parameter, &data16,
                     sizeof(data16));
    data8 = SPDM_ALGORITHMS_OPAQUE_DATA_FORMAT_1 | SPDM_ALGORITHMS_MULTI_KEY_CONN;
    libspdm_set_data(spdm_context, LIBSPDM_DATA_OTHER_PARAMS_SUPPORT, &parameter,
                     &data8, sizeof(data8));
    data32 = SPDM_ALGORITHMS_PQC_ASYM_ALGO_ML_DSA_44 |
             SPDM_ALGORITHMS_PQC_ASYM_ALGO_ML_DSA_65 |
             SPDM_ALGORITHMS_PQC_ASYM_ALGO_ML_DSA_87 |
             SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHA2_128S |
             SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHAKE_128S |
             SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHA2_128F |
             SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHAKE_128F |
             SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHA2_192S |
             SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHAKE_192S |
             SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHA2_192F |
             SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHAKE_192F |
             SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHA2_256S |
             SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHAKE_256S |
             SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHA2_256F |
             SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHAKE_256F;
    libspdm_set_data(spdm_context, LIBSPDM_DATA_PQC_ASYM_ALGO, &parameter,
                     &data32, sizeof(data32));
    data32 = SPDM_ALGORITHMS_PQC_ASYM_ALGO_ML_DSA_44 |
             SPDM_ALGORITHMS_PQC_ASYM_ALGO_ML_DSA_65 |
             SPDM_ALGORITHMS_PQC_ASYM_ALGO_ML_DSA_87 |
             SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHA2_128S |
             SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHAKE_128S |
             SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHA2_128F |
             SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHAKE_128F |
             SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHA2_192S |
             SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHAKE_192S |
             SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHA2_192F |
             SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHAKE_192F |
             SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHA2_256S |
             SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHAKE_256S |
             SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHA2_256F |
             SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHAKE_256F;
    libspdm_set_data(spdm_context, LIBSPDM_DATA_REQ_PQC_ASYM_ALG, &parameter,
                     &data32, sizeof(data32));
    data32 = SPDM_ALGORITHMS_KEM_ALG_ML_KEM_512 |
             SPDM_ALGORITHMS_KEM_ALG_ML_KEM_768 |
             SPDM_ALGORITHMS_KEM_ALG_ML_KEM_1024;
    libspdm_set_data(spdm_context, LIBSPDM_DATA_KEM_ALG, &parameter,
                     &data32, sizeof(data32));

    status = libspdm_init_connection (spdm_context, false);
    if (LIBSPDM_STATUS_IS_ERROR(status)) {
        return false;
    }

    test_buffer = (void *)spdm_test_context->test_scratch_buffer;
    LIBSPDM_ASSERT(sizeof(spdm_test_context->test_scratch_buffer) >=
                   sizeof(spdm_measurements_test_buffer_t));
    libspdm_zero_mem(test_buffer, sizeof(spdm_measurements_test_buffer_t));
    spdm_test_context->test_scratch_buffer_size = sizeof(spdm_measurements_test_buffer_t);

    data_size = sizeof(version);
    libspdm_zero_mem(&parameter, sizeof(parameter));
    parameter.location = LIBSPDM_DATA_LOCATION_CONNECTION;
    libspdm_get_data(spdm_context, LIBSPDM_DATA_SPDM_VERSION, &parameter, &version, &data_size);
    test_buffer->version = (version >> SPDM_VERSION_NUMBER_SHIFT_BIT);

    data_size = sizeof(test_buffer->rsp_cap_flags);
    libspdm_zero_mem(&parameter, sizeof(parameter));
    parameter.location = LIBSPDM_DATA_LOCATION_CONNECTION;
    libspdm_get_data(spdm_context, LIBSPDM_DATA_CAPABILITY_FLAGS, &parameter,
                     &test_buffer->rsp_cap_flags, &data_size);
    if (((test_buffer->rsp_cap_flags & SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP) == 0) ||
        (((test_buffer->rsp_cap_flags & SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG) != 0) &&
         ((test_buffer->rsp_cap_flags & SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CERT_CAP) == 0))) {
        return false;
    }

    data_size = sizeof(test_buffer->hash_algo);
    libspdm_get_data(spdm_context, LIBSPDM_DATA_BASE_HASH_ALGO, &parameter, &test_buffer->hash_algo,
                     &data_size);
    test_buffer->hash_size = libspdm_get_hash_size(test_buffer->hash_algo);

    data_size = sizeof(test_buffer->asym_algo);
    libspdm_get_data(spdm_context, LIBSPDM_DATA_BASE_ASYM_ALGO, &parameter, &test_buffer->asym_algo,
                     &data_size);
    data_size = sizeof(test_buffer->pqc_asym_algo);
    libspdm_get_data(spdm_context, LIBSPDM_DATA_PQC_ASYM_ALGO, &parameter, &test_buffer->pqc_asym_algo,
                     &data_size);
    if (test_buffer->asym_algo != 0) {
        test_buffer->signature_size = libspdm_get_asym_signature_size(test_buffer->asym_algo);
    } else if (test_buffer->pqc_asym_algo != 0) {
        test_buffer->signature_size = libspdm_get_pqc_asym_signature_size(test_buffer->pqc_asym_algo);
    } else {
        return false;
    }

    status = libspdm_get_digest (spdm_context, NULL, &test_buffer->slot_mask, NULL);
    if (LIBSPDM_STATUS_IS_ERROR(status)) {
        return false;
    }

    meas_slot_mask = spdm_test_filter_valid_slot_mask (
        spdm_context, test_buffer->slot_mask, SPDM_KEY_USAGE_BIT_MASK_MEASUREMENT_USE);

    challenge_slot_mask = spdm_test_filter_valid_slot_mask (
        spdm_context, test_buffer->slot_mask, SPDM_KEY_USAGE_BIT_MASK_CHALLENGE_USE);

    /* Skip slots in the "Exists with key" state (CertModel=0). They have no certificate chain. */
    cert_slot_mask = spdm_test_filter_valid_slot_mask (spdm_context, test_buffer->slot_mask, 0);

    for (slot_id = 0; slot_id < SPDM_MAX_SLOT_COUNT; slot_id++) {
        if ((cert_slot_mask & (0x1 << slot_id)) == 0) {
            continue;
        }

        m_cert_chain_buffer_size = sizeof(m_cert_chain_buffer);
        status = libspdm_get_certificate (spdm_context, NULL, slot_id,
                                          &m_cert_chain_buffer_size, m_cert_chain_buffer);
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            return false;
        }

        if ((challenge_slot_mask & (0x1 << slot_id)) == 0) {
            continue;
        }

        status = libspdm_challenge (spdm_context, NULL, slot_id,
                                    SPDM_CHALLENGE_REQUEST_ALL_MEASUREMENTS_HASH,
                                    &test_buffer->measurement_summary_hash, NULL);
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            return false;
        }
    }

    if (need_session) {
        if ((test_buffer->rsp_cap_flags & SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP) == 0) {
            return false;
        }

        key_ex_slot_mask = spdm_test_filter_valid_slot_mask (
            spdm_context, test_buffer->slot_mask, SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE);
        key_ex_slot_id = spdm_test_get_first_slot_id (key_ex_slot_mask);
        if (key_ex_slot_id == SPDM_MAX_SLOT_COUNT) {
            return false;
        }

        status = libspdm_start_session (spdm_context, false, NULL, 0,
                                        SPDM_KEY_EXCHANGE_REQUEST_ALL_MEASUREMENTS_HASH,
                                        key_ex_slot_id, 0, &test_buffer->session_id, NULL,
                                        &test_buffer->measurement_summary_hash);
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            return false;
        }
    }

    test_buffer->slot_mask = meas_slot_mask;

    spdm_test_context->test_scratch_buffer_size = offsetof(spdm_measurements_test_buffer_t,
                                                           measurement_summary_hash) +
                                                  test_buffer->hash_size;

    return true;
}

bool spdm_test_case_measurements_setup_version_10 (void *test_context)
{
    spdm_version_number_t spdm_version[] = {
        SPDM_MESSAGE_VERSION_10 << SPDM_VERSION_NUMBER_SHIFT_BIT
    };
    return spdm_test_case_measurements_setup_vca_challenge_session (test_context, false,
                                                                    LIBSPDM_ARRAY_SIZE(
                                                                        spdm_version),
                                                                    spdm_version);
}

bool spdm_test_case_measurements_setup_version_11 (void *test_context)
{
    spdm_version_number_t spdm_version[] = {
        SPDM_MESSAGE_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT
    };
    return spdm_test_case_measurements_setup_vca_challenge_session (test_context, false,
                                                                    LIBSPDM_ARRAY_SIZE(
                                                                        spdm_version),
                                                                    spdm_version);
}

bool spdm_test_case_measurements_setup_version_12 (void *test_context)
{
    spdm_version_number_t spdm_version[] = {
        SPDM_MESSAGE_VERSION_12 << SPDM_VERSION_NUMBER_SHIFT_BIT,
        SPDM_MESSAGE_VERSION_13 << SPDM_VERSION_NUMBER_SHIFT_BIT,
        SPDM_MESSAGE_VERSION_14 << SPDM_VERSION_NUMBER_SHIFT_BIT,
    };
    return spdm_test_case_measurements_setup_vca_challenge_session (test_context, false,
                                                                    LIBSPDM_ARRAY_SIZE(
                                                                        spdm_version),
                                                                    spdm_version);
}

bool spdm_test_case_measurements_setup_version_11_session (void *test_context)
{
    spdm_version_number_t spdm_version[] = {
        SPDM_MESSAGE_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT
    };
    return spdm_test_case_measurements_setup_vca_challenge_session (test_context, true,
                                                                    LIBSPDM_ARRAY_SIZE(
                                                                        spdm_version),
                                                                    spdm_version);
}

bool spdm_test_case_measurements_setup_version_12_session (void *test_context)
{
    spdm_version_number_t spdm_version[] = {
        SPDM_MESSAGE_VERSION_12 << SPDM_VERSION_NUMBER_SHIFT_BIT,
        SPDM_MESSAGE_VERSION_13 << SPDM_VERSION_NUMBER_SHIFT_BIT,
        SPDM_MESSAGE_VERSION_14 << SPDM_VERSION_NUMBER_SHIFT_BIT,
    };
    return spdm_test_case_measurements_setup_vca_challenge_session (test_context, true,
                                                                    LIBSPDM_ARRAY_SIZE(
                                                                        spdm_version),
                                                                    spdm_version);
}

bool spdm_test_case_measurements_setup_version_any (void *test_context)
{
    return spdm_test_case_measurements_setup_vca_challenge_session (test_context, false, 0, NULL);
}

bool spdm_test_case_measurements_setup_version_any_session_cap (void *test_context)
{
    spdm_version_number_t spdm_version[] = {
        SPDM_MESSAGE_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT,
        SPDM_MESSAGE_VERSION_12 << SPDM_VERSION_NUMBER_SHIFT_BIT,
        SPDM_MESSAGE_VERSION_13 << SPDM_VERSION_NUMBER_SHIFT_BIT,
        SPDM_MESSAGE_VERSION_14 << SPDM_VERSION_NUMBER_SHIFT_BIT,
    };
    bool result;
    spdm_test_context_t *spdm_test_context;
    spdm_measurements_test_buffer_t *test_buffer;

    spdm_test_context = test_context;
    test_buffer = (void *)spdm_test_context->test_scratch_buffer;

    result = spdm_test_case_measurements_setup_vca_challenge_session (test_context, false,
                                                                      LIBSPDM_ARRAY_SIZE(
                                                                          spdm_version),
                                                                      spdm_version);
    if (!result) {
        return false;
    }
    if ((test_buffer->rsp_cap_flags & SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP) == 0) {
        return false;
    }
    return true;
}

bool spdm_test_measurement_parse_record (uint8_t number_of_blocks_in,
                                         uint32_t measurement_record_length_in,
                                         uint8_t *measurement_record,
                                         uint8_t *number_of_blocks_out,
                                         uint32_t *measurement_record_length_out)
{
    size_t index;
    uint16_t measurement_size;
    uint8_t *measurement_record_end;

    measurement_record_end = measurement_record + measurement_record_length_in;
    *number_of_blocks_out = 0;
    *measurement_record_length_out = 0;
    for (index = 0; index < number_of_blocks_in; index++) {
        if ((size_t)measurement_record + sizeof(spdm_measurement_block_common_header_t) >
            (size_t)measurement_record_end) {
            return false;
        }
        measurement_size =
            ((spdm_measurement_block_common_header_t *)measurement_record)->measurement_size;
        if ((size_t)measurement_record + sizeof(spdm_measurement_block_common_header_t) +
            measurement_size >
            (size_t)measurement_record_end) {
            return false;
        }
        *number_of_blocks_out += 1;
        *measurement_record_length_out += sizeof(spdm_measurement_block_common_header_t) +
                                          measurement_size;

        measurement_record =
            (void *)((size_t)measurement_record + sizeof(spdm_measurement_block_common_header_t) +
                     measurement_size);
    }

    LIBSPDM_ASSERT (*measurement_record_length_out <= measurement_record_length_in);
    if (*measurement_record_length_out < measurement_record_length_in) {
        return false;
    }

    return true;
}

void spdm_test_measurement_set_index_mask (uint8_t *measurement_index_mask,
                                           uint8_t measurement_index)
{
    uint8_t index;
    uint8_t offset;

    index = measurement_index / 8;
    offset = measurement_index & 0x7;

    measurement_index_mask[index] |= (1 << offset);
}

bool spdm_test_measurement_has_valid_index (uint8_t *measurement_index_mask,
                                            uint8_t measurement_index)
{
    uint8_t index;
    uint8_t offset;

    index = measurement_index / 8;
    offset = measurement_index & 0x7;

    return (measurement_index_mask[index] & (1 << offset)) != 0;
}

bool spdm_test_measurement_calc_summary_hash (uint8_t spdm_version,
                                              uint32_t hash_algo,
                                              uint8_t number_of_blocks_in,
                                              uint32_t measurement_record_length_in,
                                              uint8_t *measurement_record,
                                              uint8_t *measurement_summary_hash,
                                              uint8_t *measurement_index_mask)
{
    uint8_t measurement_data[LIBSPDM_MAX_MEASUREMENT_RECORD_SIZE];
    uint32_t measurment_data_size;
    size_t index;
    uint16_t measurement_size;
    uint8_t *measurement_record_end;
    bool result;

    libspdm_zero_mem (measurement_index_mask, 256 / 8);

    measurement_record_end = measurement_record + measurement_record_length_in;

    LIBSPDM_ASSERT (measurement_record_length_in <= LIBSPDM_MAX_MEASUREMENT_RECORD_SIZE);

    measurment_data_size = 0;
    for (index = 0; index < number_of_blocks_in; index++) {
        LIBSPDM_ASSERT ((size_t)measurement_record + sizeof(spdm_measurement_block_common_header_t) <
                        (size_t)measurement_record_end);
        measurement_size =
            ((spdm_measurement_block_common_header_t *)measurement_record)->measurement_size;
        LIBSPDM_ASSERT ((size_t)measurement_record + sizeof(spdm_measurement_block_common_header_t) + measurement_size <=
                        (size_t)measurement_record_end);

        spdm_test_measurement_set_index_mask (
            measurement_index_mask,
            ((spdm_measurement_block_common_header_t *)measurement_record)->index);

        LIBSPDM_ASSERT (measurment_data_size < LIBSPDM_MAX_MEASUREMENT_RECORD_SIZE);
        libspdm_copy_mem (&measurement_data[measurment_data_size],
                           LIBSPDM_MAX_MEASUREMENT_RECORD_SIZE - measurment_data_size,
                           measurement_record,
                          sizeof(spdm_measurement_block_common_header_t) + measurement_size);
        measurment_data_size += sizeof(spdm_measurement_block_common_header_t) +
                                measurement_size;

        measurement_record =
            (void *)((size_t)measurement_record + sizeof(spdm_measurement_block_common_header_t) +
                     measurement_size);
    }
    result = libspdm_hash_all(hash_algo, measurement_data,
                              measurment_data_size, measurement_summary_hash);

    return result;
}

bool spdm_test_measurement_get_measure_record_by_index (
    uint8_t number_of_blocks,
    uint8_t *measurement_record_in,
    uint32_t measurement_record_length_in,
    uint8_t measurement_index,
    uint8_t **measurement_record_out,
    uint32_t *measurement_record_length_out)
{
    size_t index;
    uint16_t measurement_size;
    uint8_t *measurement_record_end;

    *measurement_record_out = NULL;
    *measurement_record_length_out = 0;

    measurement_record_end = measurement_record_in + measurement_record_length_in;

    LIBSPDM_ASSERT (measurement_record_length_in <= LIBSPDM_MAX_MEASUREMENT_RECORD_SIZE);

    for (index = 0; index < number_of_blocks; index++) {
        LIBSPDM_ASSERT ((size_t)measurement_record_in +
                        sizeof(spdm_measurement_block_common_header_t) <
                        (size_t)measurement_record_end);
        measurement_size =
            ((spdm_measurement_block_common_header_t *)measurement_record_in)->measurement_size;
        LIBSPDM_ASSERT ((size_t)measurement_record_in +
                        sizeof(spdm_measurement_block_common_header_t) + measurement_size <=
                        (size_t)measurement_record_end);

        if (measurement_index ==
            ((spdm_measurement_block_common_header_t *)measurement_record_in)->index) {
            if (*measurement_record_out != NULL) {
                /* duplication */
                return false;
            }
            *measurement_record_out = measurement_record_in;
            *measurement_record_length_out = sizeof(spdm_measurement_block_common_header_t) +
                                             measurement_size;
        }

        measurement_record_in =
            (void *)((size_t)measurement_record_in +
                     sizeof(spdm_measurement_block_common_header_t) +
                     measurement_size);
    }

    if (*measurement_record_out == NULL) {
        /* not found */
        return false;
    }
    return true;
}

void spdm_test_case_measurements_success_10_11_12 (void *test_context, uint8_t version,
                                                   bool need_session)
{
    spdm_test_context_t *spdm_test_context;
    void *spdm_context;
    libspdm_return_t status;
    uint8_t spdm_request_buffer[sizeof(spdm_get_measurements_request_13_t)];
    size_t spdm_request_size;
    uint8_t requester_context[SPDM_REQ_CONTEXT_SIZE];
    uint8_t *response_requester_context;
    size_t requester_context_size;
    spdm_measurements_response_t *spdm_response;
    uint8_t message[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t spdm_response_size;
    common_test_result_t test_result;
    spdm_measurements_test_buffer_t *test_buffer;
    uint32_t measurement_record_length;
    uint16_t *opaque_length_ptr;
    uint32_t signature_size;
    uint8_t *signature_ptr;
    uint8_t slot_id;
    bool result;
    uint8_t number_of_blocks_out;
    uint32_t measurement_record_length_out;
    uint8_t measurement_summary_hash[LIBSPDM_MAX_HASH_SIZE];
    uint8_t measurement_record[LIBSPDM_MAX_MEASUREMENT_RECORD_SIZE];
    uint32_t measurement_record_size;
    uint8_t measurement_block_count;
    uint8_t measurement_index_mask[256 / 8];
    uint8_t meas_index;
    uint8_t meas_count;
    uint8_t *measurement_record_out;
    common_test_case_id case_id;
    uint32_t *session_id;

    spdm_test_context = test_context;
    spdm_context = spdm_test_context->spdm_context;
    test_buffer = (void *)spdm_test_context->test_scratch_buffer;
    LIBSPDM_ASSERT(spdm_test_context->test_scratch_buffer_size ==
                   offsetof(spdm_measurements_test_buffer_t, measurement_summary_hash) +
                   test_buffer->hash_size);

    requester_context_size = (test_buffer->version >= SPDM_MESSAGE_VERSION_13) ?
                             SPDM_REQ_CONTEXT_SIZE : 0;

    session_id = NULL;
    switch (version) {
    case SPDM_MESSAGE_VERSION_10:
        LIBSPDM_ASSERT (test_buffer->version == SPDM_MESSAGE_VERSION_10);
        case_id = SPDM_RESPONDER_TEST_CASE_MEASUREMENTS_SUCCESS_10;
        break;
    case SPDM_MESSAGE_VERSION_11:
        LIBSPDM_ASSERT (test_buffer->version == SPDM_MESSAGE_VERSION_11);
        if (need_session) {
            session_id = &test_buffer->session_id;
            case_id = SPDM_RESPONDER_TEST_CASE_MEASUREMENTS_SUCCESS_11_IN_DHE_SESSION;
        } else {
            case_id = SPDM_RESPONDER_TEST_CASE_MEASUREMENTS_SUCCESS_11;
        }
        break;
    case SPDM_MESSAGE_VERSION_12:
    case SPDM_MESSAGE_VERSION_13:
    case SPDM_MESSAGE_VERSION_14:
        LIBSPDM_ASSERT ((test_buffer->version == SPDM_MESSAGE_VERSION_12) ||
                        (test_buffer->version == SPDM_MESSAGE_VERSION_13) ||
                        (test_buffer->version == SPDM_MESSAGE_VERSION_14));
        if (need_session) {
            session_id = &test_buffer->session_id;
            case_id = SPDM_RESPONDER_TEST_CASE_MEASUREMENTS_SUCCESS_12_IN_DHE_SESSION;
        } else {
            case_id = SPDM_RESPONDER_TEST_CASE_MEASUREMENTS_SUCCESS_12;
        }
        break;
    default:
        LIBSPDM_ASSERT(false);
        return;
    }

    if (session_id != NULL) {
        common_test_record_test_message ("test session_id - 0x%08x\n", *session_id);
    }
    if (version == SPDM_MESSAGE_VERSION_10) {
        test_buffer->slot_mask = 0x1;
    }
    for (slot_id = 0; slot_id < SPDM_MAX_SLOT_COUNT; slot_id++) {
        if ((test_buffer->slot_mask & (0x1 << slot_id)) == 0) {
            continue;
        }
        if (version > SPDM_MESSAGE_VERSION_10) {
            common_test_record_test_message ("test slot - 0x%02x\n", slot_id);
        }

        /* get number */
        common_test_record_test_message ("test number\n");
        libspdm_get_random_number(SPDM_REQ_CONTEXT_SIZE, requester_context);
        spdm_request_size = spdm_test_case_measurements_build_request (
            test_buffer->version,
            ((test_buffer->rsp_cap_flags & SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG) != 0) ?
            SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE : 0,
            SPDM_GET_MEASUREMENTS_REQUEST_MEASUREMENT_OPERATION_TOTAL_NUMBER_OF_MEASUREMENTS,
            slot_id, requester_context, spdm_request_buffer);

        spdm_response = (void *)message;
        spdm_response_size = sizeof(message);
        libspdm_zero_mem(message, sizeof(message));
        status = libspdm_send_receive_data(spdm_context, session_id, false,
                                           spdm_request_buffer, spdm_request_size,
                                           spdm_response, &spdm_response_size);
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            common_test_record_test_assertion (
                SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS, case_id, 0,
                COMMON_TEST_RESULT_NOT_TESTED, "send/receive failure");
            return;
        }

        if ((test_buffer->rsp_cap_flags & SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG) != 0) {
            signature_size = test_buffer->signature_size;
        } else {
            signature_size = 0;
        }
        if (spdm_response_size < sizeof(spdm_measurements_response_t) +
            SPDM_NONCE_SIZE + sizeof(uint16_t) +
            requester_context_size + signature_size) {
            test_result = COMMON_TEST_RESULT_FAIL;
        } else {
            measurement_record_length = libspdm_read_uint24 (
                spdm_response->measurement_record_length);
            if (spdm_response_size < sizeof(spdm_measurements_response_t) +
                measurement_record_length + SPDM_NONCE_SIZE +
                sizeof(uint16_t) + requester_context_size + signature_size) {
                test_result = COMMON_TEST_RESULT_FAIL;
            } else {
                opaque_length_ptr =
                    (void *)((size_t)spdm_response + sizeof(spdm_measurements_response_t) +
                             measurement_record_length + SPDM_NONCE_SIZE);
                if (spdm_response_size < sizeof(spdm_measurements_response_t) +
                    measurement_record_length + SPDM_NONCE_SIZE +
                    sizeof(uint16_t) + *opaque_length_ptr +
                    requester_context_size + signature_size) {
                    test_result = COMMON_TEST_RESULT_FAIL;
                } else {
                    test_result = COMMON_TEST_RESULT_PASS;
                }
            }
        }
        common_test_record_test_assertion (
            SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS, case_id, 1,
            test_result, "response size - %d", spdm_response_size);
        if (test_result == COMMON_TEST_RESULT_FAIL) {
            return;
        }
        response_requester_context =
            (void *)((size_t)spdm_response + sizeof(spdm_measurements_response_t) +
                     measurement_record_length + SPDM_NONCE_SIZE +
                     sizeof(uint16_t) + *opaque_length_ptr);
        signature_ptr = response_requester_context + requester_context_size;

        if (spdm_response->header.request_response_code == SPDM_MEASUREMENTS) {
            test_result = COMMON_TEST_RESULT_PASS;
        } else {
            test_result = COMMON_TEST_RESULT_FAIL;
        }
        common_test_record_test_assertion (
            SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS, case_id, 2,
            test_result, "response code - 0x%02x", spdm_response->header.request_response_code);
        if (test_result == COMMON_TEST_RESULT_FAIL) {
            return;
        }

        if (spdm_response->header.spdm_version == test_buffer->version) {
            test_result = COMMON_TEST_RESULT_PASS;
        } else {
            test_result = COMMON_TEST_RESULT_FAIL;
        }
        common_test_record_test_assertion (
            SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS, case_id, 3,
            test_result, "response version - 0x%02x", spdm_response->header.spdm_version);
        if (test_result == COMMON_TEST_RESULT_FAIL) {
            return;
        }

        if (spdm_response->header.param1 > 0) {
            test_result = COMMON_TEST_RESULT_PASS;
        } else {
            test_result = COMMON_TEST_RESULT_FAIL;
        }
        common_test_record_test_assertion (
            SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS, case_id, 4,
            test_result, "response param1 - 0x%02x", spdm_response->header.param1);
        if (test_result == COMMON_TEST_RESULT_FAIL) {
            return;
        }

        if (spdm_response->number_of_blocks == 0) {
            test_result = COMMON_TEST_RESULT_PASS;
        } else {
            test_result = COMMON_TEST_RESULT_FAIL;
        }
        common_test_record_test_assertion (
            SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS, case_id, 5,
            test_result, "response number_of_blocks - 0x%02x", spdm_response->number_of_blocks);
        if (test_result == COMMON_TEST_RESULT_FAIL) {
            return;
        }

        if (measurement_record_length == 0) {
            test_result = COMMON_TEST_RESULT_PASS;
        } else {
            test_result = COMMON_TEST_RESULT_FAIL;
        }
        common_test_record_test_assertion (
            SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS, case_id, 6,
            test_result, "response measurement_record_length - 0x%06x", measurement_record_length);
        if (test_result == COMMON_TEST_RESULT_FAIL) {
            return;
        }

        if ((test_buffer->rsp_cap_flags & SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG) != 0) {

            status = libspdm_append_message_m(spdm_context, NULL,
                                              spdm_request_buffer, spdm_request_size);
            if (LIBSPDM_STATUS_IS_ERROR(status)) {
                common_test_record_test_assertion (
                    SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS, case_id, 0,
                    COMMON_TEST_RESULT_NOT_TESTED, "append_message_m failure");
                return;
            }
            status = libspdm_append_message_m(spdm_context, NULL,
                                              spdm_response,
                                              (size_t)signature_ptr - (size_t)spdm_response);
            if (LIBSPDM_STATUS_IS_ERROR(status)) {
                common_test_record_test_assertion (
                    SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS, case_id, 0,
                    COMMON_TEST_RESULT_NOT_TESTED, "append_message_m failure");
                return;
            }

            if (version >= SPDM_MESSAGE_VERSION_10) {
                if ((spdm_response->header.param2 & SPDM_MEASUREMENTS_RESPONSE_SLOT_ID_MASK) ==
                    slot_id) {
                    test_result = COMMON_TEST_RESULT_PASS;
                } else {
                    test_result = COMMON_TEST_RESULT_FAIL;
                }
                common_test_record_test_assertion (
                    SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS, case_id, 7,
                    test_result, "response param2 (slot_id) - 0x%02x",
                    spdm_response->header.param2 & SPDM_MEASUREMENTS_RESPONSE_SLOT_ID_MASK);
                if (test_result == COMMON_TEST_RESULT_FAIL) {
                    return;
                }
            }
            if (version >= SPDM_MESSAGE_VERSION_12) {
                if (((spdm_response->header.param2 &
                      SPDM_MEASUREMENTS_RESPONSE_CONTENT_CHANGE_MASK) ==
                     SPDM_MEASUREMENTS_RESPONSE_CONTENT_CHANGE_NO_DETECTION) ||
                    ((spdm_response->header.param2 &
                      SPDM_MEASUREMENTS_RESPONSE_CONTENT_CHANGE_MASK) ==
                     SPDM_MEASUREMENTS_RESPONSE_CONTENT_NO_CHANGE_DETECTED) ) {
                    test_result = COMMON_TEST_RESULT_PASS;
                } else {
                    test_result = COMMON_TEST_RESULT_FAIL;
                }
                common_test_record_test_assertion (
                    SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS, case_id, 7,
                    test_result, "response param2 (content changed) - 0x%02x",
                    spdm_response->header.param2 & SPDM_MEASUREMENTS_RESPONSE_CONTENT_CHANGE_MASK);
                if (test_result == COMMON_TEST_RESULT_FAIL) {
                    return;
                }
            }

            result = libspdm_verify_measurement_signature(
                spdm_context, NULL, slot_id, signature_ptr, signature_size);
            if (result) {
                test_result = COMMON_TEST_RESULT_PASS;
            } else {
                test_result = COMMON_TEST_RESULT_FAIL;
            }
            common_test_record_test_assertion (
                SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS, case_id, 7,
                test_result, "response signature");
            if (test_result == COMMON_TEST_RESULT_FAIL) {
                return;
            }

            if (test_buffer->version >= SPDM_MESSAGE_VERSION_13) {
                if (memcmp(response_requester_context, requester_context,
                           SPDM_REQ_CONTEXT_SIZE) == 0) {
                    test_result = COMMON_TEST_RESULT_PASS;
                } else {
                    test_result = COMMON_TEST_RESULT_FAIL;
                }
                common_test_record_test_assertion (
                    SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS, case_id, 22,
                    test_result, "response requester_context");
                if (test_result == COMMON_TEST_RESULT_FAIL) {
                    return;
                }
            }

            libspdm_reset_message_m (spdm_context, NULL);
        }


        /* get all */
        common_test_record_test_message ("test all\n");
        libspdm_get_random_number(SPDM_REQ_CONTEXT_SIZE, requester_context);
        spdm_request_size = spdm_test_case_measurements_build_request (
            test_buffer->version,
            ((test_buffer->rsp_cap_flags & SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG) != 0) ?
            SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE : 0,
            SPDM_GET_MEASUREMENTS_REQUEST_MEASUREMENT_OPERATION_ALL_MEASUREMENTS,
            slot_id, requester_context, spdm_request_buffer);

        spdm_response = (void *)message;
        spdm_response_size = sizeof(message);
        libspdm_zero_mem(message, sizeof(message));
        status = libspdm_send_receive_data(spdm_context, session_id, false,
                                           spdm_request_buffer, spdm_request_size,
                                           spdm_response, &spdm_response_size);
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            common_test_record_test_assertion (
                SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS, case_id, 0,
                COMMON_TEST_RESULT_NOT_TESTED, "send/receive failure");
            return;
        }

        if ((test_buffer->rsp_cap_flags & SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG) != 0) {
            signature_size = test_buffer->signature_size;
        } else {
            signature_size = 0;
        }
        if (spdm_response_size < sizeof(spdm_measurements_response_t) +
            SPDM_NONCE_SIZE + sizeof(uint16_t) +
            requester_context_size + signature_size) {
            test_result = COMMON_TEST_RESULT_FAIL;
        } else {
            measurement_record_length = libspdm_read_uint24 (
                spdm_response->measurement_record_length);
            if (spdm_response_size < sizeof(spdm_measurements_response_t) +
                measurement_record_length + SPDM_NONCE_SIZE +
                sizeof(uint16_t) + requester_context_size + signature_size) {
                test_result = COMMON_TEST_RESULT_FAIL;
            } else {
                opaque_length_ptr =
                    (void *)((size_t)spdm_response + sizeof(spdm_measurements_response_t) +
                             measurement_record_length + SPDM_NONCE_SIZE);
                if (spdm_response_size < sizeof(spdm_measurements_response_t) +
                    measurement_record_length + SPDM_NONCE_SIZE +
                    sizeof(uint16_t) + *opaque_length_ptr +
                    requester_context_size + signature_size) {
                    test_result = COMMON_TEST_RESULT_FAIL;
                } else {
                    test_result = COMMON_TEST_RESULT_PASS;
                }
            }
        }
        common_test_record_test_assertion (
            SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS, case_id, 8,
            test_result, "response size - %d", spdm_response_size);
        if (test_result == COMMON_TEST_RESULT_FAIL) {
            return;
        }
        response_requester_context =
            (void *)((size_t)spdm_response + sizeof(spdm_measurements_response_t) +
                     measurement_record_length + SPDM_NONCE_SIZE +
                     sizeof(uint16_t) + *opaque_length_ptr);
        signature_ptr = response_requester_context + requester_context_size;

        if (spdm_response->header.request_response_code == SPDM_MEASUREMENTS) {
            test_result = COMMON_TEST_RESULT_PASS;
        } else {
            test_result = COMMON_TEST_RESULT_FAIL;
        }
        common_test_record_test_assertion (
            SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS, case_id, 9,
            test_result, "response code - 0x%02x", spdm_response->header.request_response_code);
        if (test_result == COMMON_TEST_RESULT_FAIL) {
            return;
        }

        if (spdm_response->header.spdm_version == test_buffer->version) {
            test_result = COMMON_TEST_RESULT_PASS;
        } else {
            test_result = COMMON_TEST_RESULT_FAIL;
        }
        common_test_record_test_assertion (
            SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS, case_id, 10,
            test_result, "response version - 0x%02x", spdm_response->header.spdm_version);
        if (test_result == COMMON_TEST_RESULT_FAIL) {
            return;
        }

        spdm_test_measurement_parse_record (spdm_response->number_of_blocks,
                                            measurement_record_length,
                                            (void *)(spdm_response + 1),
                                            &number_of_blocks_out,
                                            &measurement_record_length_out);
        if ((spdm_response->number_of_blocks > 0) &&
            (spdm_response->number_of_blocks == number_of_blocks_out)) {
            test_result = COMMON_TEST_RESULT_PASS;
        } else {
            test_result = COMMON_TEST_RESULT_FAIL;
        }
        common_test_record_test_assertion (
            SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS, case_id, 11,
            test_result, "response number_of_blocks - 0x%02x, get - 0x%02x",
            spdm_response->number_of_blocks, number_of_blocks_out);
        if (test_result == COMMON_TEST_RESULT_FAIL) {
            return;
        }

        if ((measurement_record_length > 0) &&
            (measurement_record_length == measurement_record_length_out)) {
            test_result = COMMON_TEST_RESULT_PASS;
        } else {
            test_result = COMMON_TEST_RESULT_FAIL;
        }
        common_test_record_test_assertion (
            SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS, case_id, 12,
            test_result, "response measurement_record_length - 0x%06x, get - 0x%06x",
            measurement_record_length, measurement_record_length_out);
        if (test_result == COMMON_TEST_RESULT_FAIL) {
            return;
        }
        libspdm_copy_mem (measurement_record, sizeof(measurement_record),
                          (void *)(spdm_response + 1), measurement_record_length);
        measurement_record_size = measurement_record_length;
        measurement_block_count = spdm_response->number_of_blocks;

        result = spdm_test_measurement_calc_summary_hash (test_buffer->version,
                                                            test_buffer->hash_algo,
                                                            spdm_response->number_of_blocks,
                                                            measurement_record_length,
                                                            (void *)(spdm_response + 1),
                                                            measurement_summary_hash,
                                                            measurement_index_mask);

        if ((test_buffer->rsp_cap_flags & SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG) != 0) {

            status = libspdm_append_message_m(spdm_context, NULL,
                                              spdm_request_buffer, spdm_request_size);
            if (LIBSPDM_STATUS_IS_ERROR(status)) {
                common_test_record_test_assertion (
                    SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS, case_id, 0,
                    COMMON_TEST_RESULT_NOT_TESTED, "append_message_m failure");
                return;
            }
            status = libspdm_append_message_m(spdm_context, NULL,
                                              spdm_response,
                                              (size_t)signature_ptr - (size_t)spdm_response);
            if (LIBSPDM_STATUS_IS_ERROR(status)) {
                common_test_record_test_assertion (
                    SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS, case_id, 0,
                    COMMON_TEST_RESULT_NOT_TESTED, "append_message_m failure");
                return;
            }

            if (version >= SPDM_MESSAGE_VERSION_10) {
                if ((spdm_response->header.param2 & SPDM_MEASUREMENTS_RESPONSE_SLOT_ID_MASK) ==
                    slot_id) {
                    test_result = COMMON_TEST_RESULT_PASS;
                } else {
                    test_result = COMMON_TEST_RESULT_FAIL;
                }
                common_test_record_test_assertion (
                    SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS, case_id, 0,
                    test_result, "response param2 (slot_id) - 0x%02x",
                    spdm_response->header.param2 & SPDM_MEASUREMENTS_RESPONSE_SLOT_ID_MASK);
                if (test_result == COMMON_TEST_RESULT_FAIL) {
                    return;
                }
            }
            if (version >= SPDM_MESSAGE_VERSION_12) {
                if (((spdm_response->header.param2 &
                      SPDM_MEASUREMENTS_RESPONSE_CONTENT_CHANGE_MASK) ==
                     SPDM_MEASUREMENTS_RESPONSE_CONTENT_CHANGE_NO_DETECTION) ||
                    ((spdm_response->header.param2 &
                      SPDM_MEASUREMENTS_RESPONSE_CONTENT_CHANGE_MASK) ==
                     SPDM_MEASUREMENTS_RESPONSE_CONTENT_NO_CHANGE_DETECTED) ) {
                    test_result = COMMON_TEST_RESULT_PASS;
                } else {
                    test_result = COMMON_TEST_RESULT_FAIL;
                }
                common_test_record_test_assertion (
                    SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS, case_id, 0,
                    test_result, "response param2 (content changed) - 0x%02x",
                    spdm_response->header.param2 & SPDM_MEASUREMENTS_RESPONSE_CONTENT_CHANGE_MASK);
                if (test_result == COMMON_TEST_RESULT_FAIL) {
                    return;
                }
            }

            result = libspdm_verify_measurement_signature(
                spdm_context, NULL, slot_id, signature_ptr, signature_size);
            if (result) {
                test_result = COMMON_TEST_RESULT_PASS;
            } else {
                test_result = COMMON_TEST_RESULT_FAIL;
            }
            common_test_record_test_assertion (
                SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS, case_id, 14,
                test_result, "response signature");
            if (test_result == COMMON_TEST_RESULT_FAIL) {
                return;
            }

            if (test_buffer->version >= SPDM_MESSAGE_VERSION_13) {
                if (memcmp(response_requester_context, requester_context,
                           SPDM_REQ_CONTEXT_SIZE) == 0) {
                    test_result = COMMON_TEST_RESULT_PASS;
                } else {
                    test_result = COMMON_TEST_RESULT_FAIL;
                }
                common_test_record_test_assertion (
                    SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS, case_id, 23,
                    test_result, "response requester_context");
                if (test_result == COMMON_TEST_RESULT_FAIL) {
                    return;
                }
            }

            libspdm_reset_message_m (spdm_context, NULL);
        }

        /* get one-by-one */
        common_test_record_test_message ("test one by one\n");

        meas_count = 0;
        for (meas_index = 1; meas_index <= 0xFE; meas_index++) {
            if (!spdm_test_measurement_has_valid_index (measurement_index_mask, meas_index)) {
                continue;
            }
            meas_count++;
            common_test_record_test_message ("test meas_index - 0x%02x, count - 0x%02x\n",
                                             meas_index, meas_count);
            libspdm_get_random_number(SPDM_REQ_CONTEXT_SIZE, requester_context);
            if (((test_buffer->rsp_cap_flags & SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG) !=
                 0) &&
                (meas_count == measurement_block_count)) {
                spdm_request_size = spdm_test_case_measurements_build_request (
                    test_buffer->version,
                    SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE,
                    meas_index, slot_id, requester_context, spdm_request_buffer);
            } else {
                spdm_request_size = spdm_test_case_measurements_build_request (
                    test_buffer->version, 0, meas_index, slot_id, requester_context,
                    spdm_request_buffer);
            }

            spdm_response = (void *)message;
            spdm_response_size = sizeof(message);
            libspdm_zero_mem(message, sizeof(message));
            status = libspdm_send_receive_data(spdm_context, session_id, false,
                                               spdm_request_buffer, spdm_request_size,
                                               spdm_response, &spdm_response_size);
            if (LIBSPDM_STATUS_IS_ERROR(status)) {
                common_test_record_test_assertion (
                    SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS, case_id, 0,
                    COMMON_TEST_RESULT_NOT_TESTED, "send/receive failure");
                return;
            }

            if (((test_buffer->rsp_cap_flags & SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG) !=
                 0) &&
                (meas_count == measurement_block_count)) {
                signature_size = test_buffer->signature_size;
            } else {
                signature_size = 0;
            }
            if (spdm_response_size < sizeof(spdm_measurements_response_t) +
                SPDM_NONCE_SIZE + sizeof(uint16_t) +
                requester_context_size + signature_size) {
                test_result = COMMON_TEST_RESULT_FAIL;
            } else {
                measurement_record_length = libspdm_read_uint24 (
                    spdm_response->measurement_record_length);
                if (spdm_response_size < sizeof(spdm_measurements_response_t) +
                    measurement_record_length + SPDM_NONCE_SIZE +
                    sizeof(uint16_t) + requester_context_size + signature_size) {
                    test_result = COMMON_TEST_RESULT_FAIL;
                } else {
                    opaque_length_ptr =
                        (void *)((size_t)spdm_response + sizeof(spdm_measurements_response_t) +
                                 measurement_record_length + SPDM_NONCE_SIZE);
                    if (spdm_response_size < sizeof(spdm_measurements_response_t) +
                        measurement_record_length + SPDM_NONCE_SIZE +
                        sizeof(uint16_t) + *opaque_length_ptr +
                        requester_context_size + signature_size) {
                        test_result = COMMON_TEST_RESULT_FAIL;
                    } else {
                        test_result = COMMON_TEST_RESULT_PASS;
                    }
                }
            }
            common_test_record_test_assertion (
                SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS, case_id, 15,
                test_result, "response size - %d", spdm_response_size);
            if (test_result == COMMON_TEST_RESULT_FAIL) {
                return;
            }
            response_requester_context =
                (void *)((size_t)spdm_response + sizeof(spdm_measurements_response_t) +
                         measurement_record_length + SPDM_NONCE_SIZE +
                         sizeof(uint16_t) + *opaque_length_ptr);
            signature_ptr = response_requester_context + requester_context_size;

            if (spdm_response->header.request_response_code == SPDM_MEASUREMENTS) {
                test_result = COMMON_TEST_RESULT_PASS;
            } else {
                test_result = COMMON_TEST_RESULT_FAIL;
            }
            common_test_record_test_assertion (
                SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS, case_id, 16,
                test_result, "response code - 0x%02x", spdm_response->header.request_response_code);
            if (test_result == COMMON_TEST_RESULT_FAIL) {
                return;
            }

            if (spdm_response->header.spdm_version == test_buffer->version) {
                test_result = COMMON_TEST_RESULT_PASS;
            } else {
                test_result = COMMON_TEST_RESULT_FAIL;
            }
            common_test_record_test_assertion (
                SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS, case_id, 17,
                test_result, "response version - 0x%02x", spdm_response->header.spdm_version);
            if (test_result == COMMON_TEST_RESULT_FAIL) {
                return;
            }

            if (spdm_response->number_of_blocks == 1) {
                test_result = COMMON_TEST_RESULT_PASS;
            } else {
                test_result = COMMON_TEST_RESULT_FAIL;
            }
            common_test_record_test_assertion (
                SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS, case_id, 18,
                test_result, "response number_of_blocks - 0x%02x", spdm_response->number_of_blocks);
            if (test_result == COMMON_TEST_RESULT_FAIL) {
                return;
            }

            result = spdm_test_measurement_get_measure_record_by_index (
                measurement_block_count, measurement_record, measurement_record_size,
                meas_index, &measurement_record_out, &measurement_record_length_out);
            if (result &&
                (measurement_record_length > 0) &&
                (measurement_record_length == measurement_record_length_out)) {
                test_result = COMMON_TEST_RESULT_PASS;
            } else {
                test_result = COMMON_TEST_RESULT_FAIL;
            }
            common_test_record_test_assertion (
                SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS, case_id, 19,
                test_result, "response measurement_record_length - 0x%06x, get - 0x%06x (dup - %x)",
                measurement_record_length, measurement_record_length_out, !result);
            if (test_result == COMMON_TEST_RESULT_FAIL) {
                return;
            }

            if (memcmp ((void *)(spdm_response + 1),
                         measurement_record_out, measurement_record_length_out) == 0) {
                test_result = COMMON_TEST_RESULT_PASS;
            } else {
                test_result = COMMON_TEST_RESULT_FAIL;
            }
            common_test_record_test_assertion (
                SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS, case_id, 20,
                test_result, "response measurement record");
            if (test_result == COMMON_TEST_RESULT_FAIL) {
                return;
            }

            status = libspdm_append_message_m(spdm_context, NULL,
                                              spdm_request_buffer, spdm_request_size);
            if (LIBSPDM_STATUS_IS_ERROR(status)) {
                common_test_record_test_assertion (
                    SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS, case_id, 0,
                    COMMON_TEST_RESULT_NOT_TESTED, "append_message_m failure");
                return;
            }
            status = libspdm_append_message_m(spdm_context, NULL,
                                              spdm_response,
                                              (size_t)signature_ptr - (size_t)spdm_response);
            if (LIBSPDM_STATUS_IS_ERROR(status)) {
                common_test_record_test_assertion (
                    SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS, case_id, 0,
                    COMMON_TEST_RESULT_NOT_TESTED, "append_message_m failure");
                return;
            }

            if (((test_buffer->rsp_cap_flags & SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG) !=
                 0) &&
                (meas_count == measurement_block_count)) {

                if (version >= SPDM_MESSAGE_VERSION_10) {
                    if ((spdm_response->header.param2 & SPDM_MEASUREMENTS_RESPONSE_SLOT_ID_MASK) ==
                        slot_id) {
                        test_result = COMMON_TEST_RESULT_PASS;
                    } else {
                        test_result = COMMON_TEST_RESULT_FAIL;
                    }
                    common_test_record_test_assertion (
                        SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS, case_id, 21,
                        test_result, "response param2 (slot_id) - 0x%02x",
                        spdm_response->header.param2 & SPDM_MEASUREMENTS_RESPONSE_SLOT_ID_MASK);
                    if (test_result == COMMON_TEST_RESULT_FAIL) {
                        return;
                    }
                }
                if (version >= SPDM_MESSAGE_VERSION_12) {
                    if (((spdm_response->header.param2 &
                          SPDM_MEASUREMENTS_RESPONSE_CONTENT_CHANGE_MASK) ==
                         SPDM_MEASUREMENTS_RESPONSE_CONTENT_CHANGE_NO_DETECTION) ||
                        ((spdm_response->header.param2 &
                          SPDM_MEASUREMENTS_RESPONSE_CONTENT_CHANGE_MASK) ==
                         SPDM_MEASUREMENTS_RESPONSE_CONTENT_NO_CHANGE_DETECTED) ) {
                        test_result = COMMON_TEST_RESULT_PASS;
                    } else {
                        test_result = COMMON_TEST_RESULT_FAIL;
                    }
                    common_test_record_test_assertion (
                        SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS, case_id, 21,
                        test_result, "response param2 (content changed) - 0x%02x",
                        spdm_response->header.param2 &
                        SPDM_MEASUREMENTS_RESPONSE_CONTENT_CHANGE_MASK);
                    if (test_result == COMMON_TEST_RESULT_FAIL) {
                        return;
                    }
                }

                result = libspdm_verify_measurement_signature(
                    spdm_context, NULL, slot_id, signature_ptr, signature_size);
                if (result) {
                    test_result = COMMON_TEST_RESULT_PASS;
                } else {
                    test_result = COMMON_TEST_RESULT_FAIL;
                }
                common_test_record_test_assertion (
                    SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS, case_id, 21,
                    test_result, "response signature");
                if (test_result == COMMON_TEST_RESULT_FAIL) {
                    return;
                }

                if (test_buffer->version >= SPDM_MESSAGE_VERSION_13) {
                    if (memcmp(response_requester_context, requester_context,
                               SPDM_REQ_CONTEXT_SIZE) == 0) {
                        test_result = COMMON_TEST_RESULT_PASS;
                    } else {
                        test_result = COMMON_TEST_RESULT_FAIL;
                    }
                    common_test_record_test_assertion (
                        SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS, case_id, 24,
                        test_result, "response requester_context");
                    if (test_result == COMMON_TEST_RESULT_FAIL) {
                        return;
                    }
                }

                libspdm_reset_message_m (spdm_context, NULL);
            }
        }
    }
}

void spdm_test_case_measurements_success_10 (void *test_context)
{
    spdm_test_case_measurements_success_10_11_12 (test_context,
                                                  SPDM_MESSAGE_VERSION_10, false);
}

void spdm_test_case_measurements_success_11 (void *test_context)
{
    spdm_test_case_measurements_success_10_11_12 (test_context,
                                                  SPDM_MESSAGE_VERSION_11, false);
}

void spdm_test_case_measurements_success_12 (void *test_context)
{
    spdm_test_case_measurements_success_10_11_12 (test_context,
                                                  SPDM_MESSAGE_VERSION_12, false);
}

void spdm_test_case_measurements_success_11_session (void *test_context)
{
    spdm_test_case_measurements_success_10_11_12 (test_context,
                                                  SPDM_MESSAGE_VERSION_11, true);
}

void spdm_test_case_measurements_success_12_session (void *test_context)
{
    spdm_test_case_measurements_success_10_11_12 (test_context,
                                                  SPDM_MESSAGE_VERSION_12, true);
}

void spdm_test_case_measurements_version_mismatch (void *test_context)
{
    spdm_test_context_t *spdm_test_context;
    void *spdm_context;
    libspdm_return_t status;
    spdm_get_measurements_request_t spdm_request;
    size_t spdm_request_size;
    spdm_measurements_response_t *spdm_response;
    uint8_t message[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t spdm_response_size;
    common_test_result_t test_result;
    spdm_measurements_test_buffer_t *test_buffer;
    uint8_t mismatched_version[2];
    size_t index;

    spdm_test_context = test_context;
    spdm_context = spdm_test_context->spdm_context;
    test_buffer = (void *)spdm_test_context->test_scratch_buffer;
    LIBSPDM_ASSERT(spdm_test_context->test_scratch_buffer_size ==
                   offsetof(spdm_measurements_test_buffer_t, measurement_summary_hash) +
                   test_buffer->hash_size);

    mismatched_version[0] = (uint8_t)(test_buffer->version - 1);
    mismatched_version[1] = (uint8_t)(test_buffer->version + 1);

    for (index = 0; index < LIBSPDM_ARRAY_SIZE(mismatched_version); index++) {
        common_test_record_test_message ("test mismatched_version - 0x%02x\n",
                                         mismatched_version[index]);
        libspdm_zero_mem(&spdm_request, sizeof(spdm_request));
        spdm_request.header.spdm_version = mismatched_version[index];
        spdm_request.header.request_response_code = SPDM_GET_MEASUREMENTS;
        spdm_request.header.param1 = 0;
        spdm_request.header.param2 =
            SPDM_GET_MEASUREMENTS_REQUEST_MEASUREMENT_OPERATION_TOTAL_NUMBER_OF_MEASUREMENTS;
        spdm_request.slot_id_param = 0;
        if ((spdm_request.header.param1 & SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE) != 0) {
            if (test_buffer->version == SPDM_MESSAGE_VERSION_10) {
                spdm_request_size = offsetof(spdm_get_measurements_request_t, slot_id_param);
            } else {
                spdm_request_size = sizeof(spdm_get_measurements_request_t);
            }
        } else {
            spdm_request_size = offsetof(spdm_get_measurements_request_t, nonce);
        }

        spdm_response = (void *)message;
        spdm_response_size = sizeof(message);
        libspdm_zero_mem(message, sizeof(message));
        status = libspdm_send_receive_data(spdm_context, NULL, false,
                                           &spdm_request, spdm_request_size,
                                           spdm_response, &spdm_response_size);
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            common_test_record_test_assertion (
                SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS,
                SPDM_RESPONDER_TEST_CASE_MEASUREMENTS_VERSION_MISMATCH, 0,
                COMMON_TEST_RESULT_NOT_TESTED, "send/receive failure");
            continue;
        }

        if (spdm_response_size >= sizeof(spdm_error_response_t)) {
            test_result = COMMON_TEST_RESULT_PASS;
        } else {
            test_result = COMMON_TEST_RESULT_FAIL;
        }
        common_test_record_test_assertion (
            SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS,
            SPDM_RESPONDER_TEST_CASE_MEASUREMENTS_VERSION_MISMATCH, 1,
            test_result, "response size - %d", spdm_response_size);
        if (test_result == COMMON_TEST_RESULT_FAIL) {
            continue;
        }

        if (spdm_response->header.request_response_code == SPDM_ERROR) {
            test_result = COMMON_TEST_RESULT_PASS;
        } else {
            test_result = COMMON_TEST_RESULT_FAIL;
        }
        common_test_record_test_assertion (
            SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS,
            SPDM_RESPONDER_TEST_CASE_MEASUREMENTS_VERSION_MISMATCH, 2,
            test_result, "response code - 0x%02x", spdm_response->header.request_response_code);
        if (test_result == COMMON_TEST_RESULT_FAIL) {
            continue;
        }

        if (spdm_response->header.spdm_version == test_buffer->version) {
            test_result = COMMON_TEST_RESULT_PASS;
        } else {
            test_result = COMMON_TEST_RESULT_FAIL;
        }
        common_test_record_test_assertion (
            SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS,
            SPDM_RESPONDER_TEST_CASE_MEASUREMENTS_VERSION_MISMATCH, 3,
            test_result, "response version - 0x%02x", spdm_response->header.spdm_version);
        if (test_result == COMMON_TEST_RESULT_FAIL) {
            continue;
        }

        if (spdm_response->header.param1 == SPDM_ERROR_CODE_VERSION_MISMATCH) {
            test_result = COMMON_TEST_RESULT_PASS;
        } else {
            test_result = COMMON_TEST_RESULT_FAIL;
        }
        common_test_record_test_assertion (
            SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS,
            SPDM_RESPONDER_TEST_CASE_MEASUREMENTS_VERSION_MISMATCH, 4,
            test_result, "response param1 - 0x%02x", spdm_response->header.param1);

        if (spdm_response->header.param2 == 0) {
            test_result = COMMON_TEST_RESULT_PASS;
        } else {
            test_result = COMMON_TEST_RESULT_FAIL;
        }
        common_test_record_test_assertion (
            SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS,
            SPDM_RESPONDER_TEST_CASE_MEASUREMENTS_VERSION_MISMATCH, 5,
            test_result, "response param2 - 0x%02x", spdm_response->header.param2);
    }
}

void spdm_test_case_measurements_invalid_request (void *test_context)
{
    spdm_test_context_t *spdm_test_context;
    void *spdm_context;
    libspdm_return_t status;
    spdm_get_measurements_request_t spdm_request;
    spdm_get_measurements_request_t spdm_request_new;
    size_t spdm_request_size;
    spdm_measurements_response_t *spdm_response;
    uint8_t message[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t spdm_response_size;
    common_test_result_t test_result;
    spdm_measurements_test_buffer_t *test_buffer;
    size_t index;
    uint8_t slot_id;

    spdm_test_context = test_context;
    spdm_context = spdm_test_context->spdm_context;
    test_buffer = (void *)spdm_test_context->test_scratch_buffer;
    LIBSPDM_ASSERT(spdm_test_context->test_scratch_buffer_size ==
                   offsetof(spdm_measurements_test_buffer_t, measurement_summary_hash) +
                   test_buffer->hash_size);

    libspdm_zero_mem(&spdm_request, sizeof(spdm_request));
    spdm_request.header.spdm_version = test_buffer->version;
    spdm_request.header.request_response_code = SPDM_GET_MEASUREMENTS;
    spdm_request.header.param1 = SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE;
    spdm_request.header.param2 =
        SPDM_GET_MEASUREMENTS_REQUEST_MEASUREMENT_OPERATION_TOTAL_NUMBER_OF_MEASUREMENTS;
    spdm_request.slot_id_param = 0;
    if ((spdm_request.header.param1 & SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE) != 0) {
        if (test_buffer->version == SPDM_MESSAGE_VERSION_10) {
            spdm_request_size = offsetof(spdm_get_measurements_request_t, slot_id_param);
        } else {
            spdm_request_size = sizeof(spdm_get_measurements_request_t);
        }
    } else {
        spdm_request_size = offsetof(spdm_get_measurements_request_t, nonce);
    }

    /*The valid slot can be detected via DIGESTS and the 0xF is valid too */
    if (test_buffer->version > SPDM_MESSAGE_VERSION_10) {
        for (index = 0; index < SPDM_MAX_SLOT_COUNT * 2 - 1; index++) {
            libspdm_copy_mem (&spdm_request_new, sizeof(spdm_request_new), &spdm_request,
                              sizeof(spdm_request));

            slot_id = (uint8_t)index;
            if ((slot_id < SPDM_MAX_SLOT_COUNT) &&
                ((test_buffer->slot_mask & (0x1 << slot_id)) != 0)) {
                continue;
            }
            common_test_record_test_message ("test invalid slot - 0x%02x\n", slot_id);
            spdm_request_new.slot_id_param = slot_id;

            spdm_response = (void *)message;
            spdm_response_size = sizeof(message);
            libspdm_zero_mem(message, sizeof(message));
            status = libspdm_send_receive_data(spdm_context, NULL, false,
                                               &spdm_request_new, spdm_request_size,
                                               spdm_response, &spdm_response_size);
            if (LIBSPDM_STATUS_IS_ERROR(status)) {
                common_test_record_test_assertion (
                    SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS,
                    SPDM_RESPONDER_TEST_CASE_MEASUREMENTS_INVALID_REQUEST, 0,
                    COMMON_TEST_RESULT_NOT_TESTED, "send/receive failure");
                continue;
            }

            if (spdm_response_size >= sizeof(spdm_error_response_t)) {
                test_result = COMMON_TEST_RESULT_PASS;
            } else {
                test_result = COMMON_TEST_RESULT_FAIL;
            }
            common_test_record_test_assertion (
                SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS,
                SPDM_RESPONDER_TEST_CASE_MEASUREMENTS_INVALID_REQUEST, 1,
                test_result, "response size - %d", spdm_response_size);
            if (test_result == COMMON_TEST_RESULT_FAIL) {
                continue;
            }

            if (spdm_response->header.request_response_code == SPDM_ERROR) {
                test_result = COMMON_TEST_RESULT_PASS;
            } else {
                test_result = COMMON_TEST_RESULT_FAIL;
            }
            common_test_record_test_assertion (
                SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS,
                SPDM_RESPONDER_TEST_CASE_MEASUREMENTS_INVALID_REQUEST, 2,
                test_result, "response code - 0x%02x", spdm_response->header.request_response_code);
            if (test_result == COMMON_TEST_RESULT_FAIL) {
                continue;
            }

            if (spdm_response->header.spdm_version == test_buffer->version) {
                test_result = COMMON_TEST_RESULT_PASS;
            } else {
                test_result = COMMON_TEST_RESULT_FAIL;
            }
            common_test_record_test_assertion (
                SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS,
                SPDM_RESPONDER_TEST_CASE_MEASUREMENTS_INVALID_REQUEST, 3,
                test_result, "response version - 0x%02x", spdm_response->header.spdm_version);
            if (test_result == COMMON_TEST_RESULT_FAIL) {
                continue;
            }

            if (spdm_response->header.param1 == SPDM_ERROR_CODE_INVALID_REQUEST) {
                test_result = COMMON_TEST_RESULT_PASS;
            } else {
                test_result = COMMON_TEST_RESULT_FAIL;
            }
            common_test_record_test_assertion (
                SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS,
                SPDM_RESPONDER_TEST_CASE_MEASUREMENTS_INVALID_REQUEST, 4,
                test_result, "response param1 - 0x%02x", spdm_response->header.param1);

            if (spdm_response->header.param2 == 0) {
                test_result = COMMON_TEST_RESULT_PASS;
            } else {
                test_result = COMMON_TEST_RESULT_FAIL;
            }
            common_test_record_test_assertion (
                SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS,
                SPDM_RESPONDER_TEST_CASE_MEASUREMENTS_INVALID_REQUEST, 5,
                test_result, "response param2 - 0x%02x", spdm_response->header.param2);
        }
    }
}

void spdm_test_case_measurements_success_measurement_block(void *test_context)
{
    spdm_test_context_t *spdm_test_context;
    void *spdm_context;
    libspdm_return_t status;
    uint8_t spdm_request_buffer[sizeof(spdm_get_measurements_request_13_t)];
    uint8_t requester_context[SPDM_REQ_CONTEXT_SIZE];
    size_t spdm_request_size;
    spdm_measurements_response_t *spdm_response;
    uint8_t message[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t spdm_response_size;
    common_test_result_t test_result;
    spdm_measurement_block_dmtf_t *measurement_block;
    spdm_measurements_test_buffer_t *test_buffer;
    size_t hash_size;
    uint8_t version;
    uint32_t measurement_record_length;
    uint32_t parsed_record_length;
    uint8_t parsed_number_of_blocks;

    spdm_test_context = test_context;
    spdm_context = spdm_test_context->spdm_context;
    test_buffer = (void *)spdm_test_context->test_scratch_buffer;
    version = test_buffer->version;

    common_test_record_test_message("SPDM Measurement Block\n");
    libspdm_get_random_number(SPDM_REQ_CONTEXT_SIZE, requester_context);
    spdm_request_size = spdm_test_case_measurements_build_request (
        test_buffer->version,
        ((test_buffer->rsp_cap_flags & SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG) != 0) ?
        SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE : 0,
        SPDM_GET_MEASUREMENTS_REQUEST_MEASUREMENT_OPERATION_ALL_MEASUREMENTS, 0,
        requester_context, spdm_request_buffer);

    spdm_response = (void *)message;
    spdm_response_size = sizeof(message);
    libspdm_zero_mem(message, sizeof(message));
    status = libspdm_send_receive_data(spdm_context, NULL, false,
                                       spdm_request_buffer, spdm_request_size,
                                       spdm_response, &spdm_response_size);
    if (LIBSPDM_STATUS_IS_ERROR(status)) {
        common_test_record_test_assertion (
            SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS,
            SPDM_RESPONDER_TEST_CASE_MEASUREMENTS_SPDM_MEASUREMENT_BLOCK, 0,
            COMMON_TEST_RESULT_NOT_TESTED, "send/receive failure");
        return;
    }

    /* The blocks are read below by their own MeasurementSize, so check first that the
     * response is a MEASUREMENTS and that its blocks fit its MeasurementRecordLength. */
    measurement_record_length = 0;
    if ((spdm_response_size >= sizeof(spdm_measurements_response_t)) &&
        (spdm_response->header.request_response_code == SPDM_MEASUREMENTS)) {
        measurement_record_length = libspdm_read_uint24 (spdm_response->measurement_record_length);
    }
    if ((spdm_response_size >= sizeof(spdm_measurements_response_t)) &&
        (spdm_response->header.request_response_code == SPDM_MEASUREMENTS) &&
        (measurement_record_length <=
         spdm_response_size - sizeof(spdm_measurements_response_t)) &&
        spdm_test_measurement_parse_record (spdm_response->number_of_blocks,
                                            measurement_record_length,
                                            (void *)(spdm_response + 1),
                                            &parsed_number_of_blocks,
                                            &parsed_record_length)) {
        test_result = COMMON_TEST_RESULT_PASS;
    } else {
        test_result = COMMON_TEST_RESULT_FAIL;
    }
    common_test_record_test_assertion (
        SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS,
        SPDM_RESPONDER_TEST_CASE_MEASUREMENTS_SPDM_MEASUREMENT_BLOCK, 6,
        test_result, "response code - 0x%02x, size - 0x%x, MeasurementRecordLength - 0x%x",
        spdm_response->header.request_response_code, (uint32_t)spdm_response_size,
        measurement_record_length);
    if (test_result == COMMON_TEST_RESULT_FAIL) {
        return;
    }

    measurement_block = (void *)(spdm_response + 1);
    for (size_t index = 0; index < spdm_response->number_of_blocks; index++) {
        if (measurement_block->measurement_block_common_header.measurement_specification ==
            SPDM_MEASUREMENT_SPECIFICATION_DMTF)
        {
            test_result = COMMON_TEST_RESULT_PASS;
        } else {
            test_result = COMMON_TEST_RESULT_FAIL;
        }
        common_test_record_test_assertion (
            SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS,
            SPDM_RESPONDER_TEST_CASE_MEASUREMENTS_SPDM_MEASUREMENT_BLOCK, 1,
            test_result, "MeasurementSpecification 0x%02x",
            measurement_block->measurement_block_common_header.measurement_specification);
        if (test_result == COMMON_TEST_RESULT_FAIL) {
            return;
        }

        if ((measurement_block->measurement_block_dmtf_header.dmtf_spec_measurement_value_type &
             SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_RAW_BIT_STREAM) == 0)
        {
            hash_size = libspdm_get_measurement_hash_size(
                ((libspdm_context_t *)spdm_context)->connection_info.algorithm.measurement_hash_algo);

            if (measurement_block->measurement_block_common_header.measurement_size ==
                (hash_size + sizeof(spdm_measurement_block_dmtf_header_t)))
            {
                test_result = COMMON_TEST_RESULT_PASS;
            } else {
                test_result = COMMON_TEST_RESULT_FAIL;
            }
            common_test_record_test_assertion(
                SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS,
                SPDM_RESPONDER_TEST_CASE_MEASUREMENTS_SPDM_MEASUREMENT_BLOCK, 2,
                test_result, "SpdmMeasurementBlock MeasurementSize - 0x%02x",
                measurement_block->measurement_block_common_header.measurement_size);
            if (test_result == COMMON_TEST_RESULT_FAIL)
            {
                return;
            }

            if (measurement_block->measurement_block_dmtf_header.dmtf_spec_measurement_value_size ==
                hash_size)
            {
                test_result = COMMON_TEST_RESULT_PASS;
            } else {
                test_result = COMMON_TEST_RESULT_FAIL;
            }
            common_test_record_test_assertion(
                SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS,
                SPDM_RESPONDER_TEST_CASE_MEASUREMENTS_SPDM_MEASUREMENT_BLOCK, 3,
                test_result, "SpdmMeasurementBlock DMTFSpecMeasurementValueSize - 0x%02x",
                measurement_block->measurement_block_dmtf_header.dmtf_spec_measurement_value_size);
            if (test_result == COMMON_TEST_RESULT_FAIL)
            {
                return;
            }
        }

        if (version >= SPDM_MESSAGE_VERSION_12)
        {
            if ((measurement_block->measurement_block_dmtf_header.
                 dmtf_spec_measurement_value_type &
                 (~SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_RAW_BIT_STREAM)) ==
                SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_DEVICE_MODE)
            {
                if (measurement_block->measurement_block_dmtf_header.
                    dmtf_spec_measurement_value_type ==
                    (SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_DEVICE_MODE |
                     SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_RAW_BIT_STREAM))
                {
                    test_result = COMMON_TEST_RESULT_PASS;
                } else {
                    test_result = COMMON_TEST_RESULT_FAIL;
                }

                common_test_record_test_assertion (
                    SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS,
                    SPDM_RESPONDER_TEST_CASE_MEASUREMENTS_SPDM_MEASUREMENT_BLOCK, 4,
                    test_result, "DMTFSpecMeasurementValueType");

                if (test_result == COMMON_TEST_RESULT_FAIL) {
                    return;
                }
            }
        }

        if (version >= SPDM_MESSAGE_VERSION_13)
        {
            if ((measurement_block->measurement_block_dmtf_header.
                 dmtf_spec_measurement_value_type &
                 SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_MASK) ==
                SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_HASH_EXTEND_MEASUREMENT)
            {
                if ((measurement_block->measurement_block_dmtf_header.
                     dmtf_spec_measurement_value_type &
                     SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_RAW_BIT_STREAM) == 0)
                {
                    test_result = COMMON_TEST_RESULT_PASS;
                } else {
                    test_result = COMMON_TEST_RESULT_FAIL;
                }

                common_test_record_test_assertion (
                    SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS,
                    SPDM_RESPONDER_TEST_CASE_MEASUREMENTS_SPDM_MEASUREMENT_BLOCK, 5,
                    test_result, "DMTFSpecMeasurementValueType (hash_extend)");

                if (test_result == COMMON_TEST_RESULT_FAIL) {
                    return;
                }
            }
        }

        measurement_block =
            (void *)((size_t)measurement_block +
                     sizeof(spdm_measurement_block_common_header_t) +
                     measurement_block->measurement_block_common_header.
                     measurement_size);
    }
}

void spdm_test_case_measurements_unexpected_request_in_session (void *test_context)
{
    spdm_test_context_t *spdm_test_context;
    void *spdm_context;
    libspdm_return_t status;
    spdm_get_measurements_request_t spdm_request;
    size_t spdm_request_size;
    spdm_measurements_response_t *spdm_response;
    size_t spdm_response_size;
    uint8_t message[LIBSPDM_MAX_SPDM_MSG_SIZE];
    common_test_result_t test_result;
    spdm_measurements_test_buffer_t *test_buffer;
    uint8_t req_slot_id_param;

    spdm_test_context = test_context;
    spdm_context = spdm_test_context->spdm_context;
    test_buffer = (void *)spdm_test_context->test_scratch_buffer;
    LIBSPDM_ASSERT(spdm_test_context->test_scratch_buffer_size ==
                   offsetof(spdm_measurements_test_buffer_t, measurement_summary_hash) +
                   test_buffer->hash_size);

    status = libspdm_send_receive_key_exchange (spdm_context,
                                                SPDM_KEY_EXCHANGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH,
                                                0, 0, &test_buffer->session_id, NULL, &req_slot_id_param,
                                                &test_buffer->measurement_summary_hash);
    if (LIBSPDM_STATUS_IS_ERROR(status)) {
        common_test_record_test_assertion (
            SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS,
            SPDM_RESPONDER_TEST_CASE_MEASUREMENTS_UNEXPECTED_REQUEST_IN_DHE_SESSION_HS,
            0,
            COMMON_TEST_RESULT_NOT_TESTED, "key_exchange failure");
        return;
    }

    libspdm_zero_mem(&spdm_request, sizeof(spdm_request));
    spdm_request.header.spdm_version = test_buffer->version;
    spdm_request.header.request_response_code = SPDM_GET_MEASUREMENTS;
    spdm_request.header.param1 = 0;
    spdm_request.header.param2 =
        SPDM_GET_MEASUREMENTS_REQUEST_MEASUREMENT_OPERATION_TOTAL_NUMBER_OF_MEASUREMENTS;
    spdm_request.slot_id_param = 0;
    if ((spdm_request.header.param1 & SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE) != 0) {
        if (test_buffer->version == SPDM_MESSAGE_VERSION_10) {
            spdm_request_size = offsetof(spdm_get_measurements_request_t, slot_id_param);
        } else {
            spdm_request_size = sizeof(spdm_get_measurements_request_t);
        }
    } else {
        spdm_request_size = offsetof(spdm_get_measurements_request_t, nonce);
    }

    spdm_response = (void *)message;
    spdm_response_size = sizeof(message);
    libspdm_zero_mem(message, sizeof(message));
    status = libspdm_send_receive_data(spdm_context, &test_buffer->session_id, false,
                                       &spdm_request, spdm_request_size,
                                       spdm_response, &spdm_response_size);
    if (LIBSPDM_STATUS_IS_ERROR(status)) {
        common_test_record_test_assertion (
            SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS,
            SPDM_RESPONDER_TEST_CASE_MEASUREMENTS_UNEXPECTED_REQUEST_IN_DHE_SESSION_HS,
            0,
            COMMON_TEST_RESULT_NOT_TESTED, "send/receive failure");
        return;
    }

    if (spdm_response_size >= sizeof(spdm_error_response_t)) {
        test_result = COMMON_TEST_RESULT_PASS;
    } else {
        test_result = COMMON_TEST_RESULT_FAIL;
    }
    common_test_record_test_assertion (
        SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS,
        SPDM_RESPONDER_TEST_CASE_MEASUREMENTS_UNEXPECTED_REQUEST_IN_DHE_SESSION_HS, 1,
        test_result, "response size - %d", spdm_response_size);
    if (test_result == COMMON_TEST_RESULT_FAIL) {
        return;
    }

    if (spdm_response->header.request_response_code == SPDM_ERROR) {
        test_result = COMMON_TEST_RESULT_PASS;
    } else {
        test_result = COMMON_TEST_RESULT_FAIL;
    }
    common_test_record_test_assertion (
        SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS,
        SPDM_RESPONDER_TEST_CASE_MEASUREMENTS_UNEXPECTED_REQUEST_IN_DHE_SESSION_HS, 2,
        test_result, "response code - 0x%02x", spdm_response->header.request_response_code);
    if (test_result == COMMON_TEST_RESULT_FAIL) {
        return;
    }

    if (spdm_response->header.spdm_version == test_buffer->version) {
        test_result = COMMON_TEST_RESULT_PASS;
    } else {
        test_result = COMMON_TEST_RESULT_FAIL;
    }
    common_test_record_test_assertion (
        SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS,
        SPDM_RESPONDER_TEST_CASE_MEASUREMENTS_UNEXPECTED_REQUEST_IN_DHE_SESSION_HS, 3,
        test_result, "response version - 0x%02x", spdm_response->header.spdm_version);
    if (test_result == COMMON_TEST_RESULT_FAIL) {
        return;
    }

    if (spdm_response->header.param1 == SPDM_ERROR_CODE_UNEXPECTED_REQUEST) {
        test_result = COMMON_TEST_RESULT_PASS;
    } else {
        test_result = COMMON_TEST_RESULT_FAIL;
    }
    common_test_record_test_assertion (
        SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS,
        SPDM_RESPONDER_TEST_CASE_MEASUREMENTS_UNEXPECTED_REQUEST_IN_DHE_SESSION_HS, 4,
        test_result, "response param1 - 0x%02x", spdm_response->header.param1);
    if (test_result == COMMON_TEST_RESULT_FAIL) {
        return;
    }

    if (spdm_response->header.param2 == 0) {
        test_result = COMMON_TEST_RESULT_PASS;
    } else {
        test_result = COMMON_TEST_RESULT_FAIL;
    }
    common_test_record_test_assertion (
        SPDM_RESPONDER_TEST_GROUP_MEASUREMENTS,
        SPDM_RESPONDER_TEST_CASE_MEASUREMENTS_UNEXPECTED_REQUEST_IN_DHE_SESSION_HS, 5,
        test_result, "response param2 - 0x%02x", spdm_response->header.param2);
}

common_test_case_t m_spdm_test_group_measurements[] = {
    {SPDM_RESPONDER_TEST_CASE_MEASUREMENTS_SUCCESS_10,
     "spdm_test_case_measurements_success_10",
     spdm_test_case_measurements_success_10,
     spdm_test_case_measurements_setup_version_10,
     spdm_test_case_common_teardown},
    {SPDM_RESPONDER_TEST_CASE_MEASUREMENTS_VERSION_MISMATCH,
     "spdm_test_case_measurements_version_mismatch",
     spdm_test_case_measurements_version_mismatch,
     spdm_test_case_measurements_setup_version_any,
     spdm_test_case_common_teardown},
    {SPDM_RESPONDER_TEST_CASE_MEASUREMENTS_INVALID_REQUEST,
     "spdm_test_case_measurements_invalid_request",
     spdm_test_case_measurements_invalid_request,
     spdm_test_case_measurements_setup_version_any,
     spdm_test_case_common_teardown},
    {SPDM_RESPONDER_TEST_CASE_MEASUREMENTS_SPDM_MEASUREMENT_BLOCK,
     "spdm_test_case_measurements_success_measurements_block",
     spdm_test_case_measurements_success_measurement_block,
     spdm_test_case_measurements_setup_version_any,
     spdm_test_case_common_teardown},
    {SPDM_RESPONDER_TEST_CASE_MEASUREMENTS_SUCCESS_11,
     "spdm_test_case_measurements_success_11",
     spdm_test_case_measurements_success_11,
     spdm_test_case_measurements_setup_version_11,
     spdm_test_case_common_teardown},
    {SPDM_RESPONDER_TEST_CASE_MEASUREMENTS_SUCCESS_11_IN_DHE_SESSION,
     "spdm_test_case_measurements_success_11_session",
     spdm_test_case_measurements_success_11_session,
     spdm_test_case_measurements_setup_version_11_session,
     spdm_test_case_common_teardown},
    {SPDM_RESPONDER_TEST_CASE_MEASUREMENTS_UNEXPECTED_REQUEST_IN_DHE_SESSION_HS,
     "spdm_test_case_measurements_unexpected_request_in_session",
     spdm_test_case_measurements_unexpected_request_in_session,
     spdm_test_case_measurements_setup_version_any_session_cap,
     spdm_test_case_common_teardown},
    {SPDM_RESPONDER_TEST_CASE_MEASUREMENTS_SUCCESS_12,
     "spdm_test_case_measurements_success_12",
     spdm_test_case_measurements_success_12,
     spdm_test_case_measurements_setup_version_12,
     spdm_test_case_common_teardown},
    {SPDM_RESPONDER_TEST_CASE_MEASUREMENTS_SUCCESS_12_IN_DHE_SESSION,
     "spdm_test_case_measurements_success_12_session",
     spdm_test_case_measurements_success_12_session,
     spdm_test_case_measurements_setup_version_12_session,
     spdm_test_case_common_teardown},
    {COMMON_TEST_ID_END, NULL, NULL},
};
