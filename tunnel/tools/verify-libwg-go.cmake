if(NOT DEFINED NM OR NOT DEFINED LIBRARY)
    message(FATAL_ERROR "NM and LIBRARY must be provided")
endif()

execute_process(
    COMMAND "${NM}" -D --defined-only "${LIBRARY}"
    RESULT_VARIABLE nm_result
    OUTPUT_VARIABLE symbols
    ERROR_VARIABLE nm_error
)
if(NOT nm_result EQUAL 0)
    message(FATAL_ERROR "Unable to inspect libwg-go.so exports: ${nm_error}")
endif()

string(FIND "${symbols}" "Java_org_amnezia_awg_GoBackend_awgSetVpnService" symbol_index)
if(symbol_index EQUAL -1)
    message(FATAL_ERROR "libwg-go.so is missing JNI export Java_org_amnezia_awg_GoBackend_awgSetVpnService")
endif()

message(STATUS "Verified JNI export awgSetVpnService in libwg-go.so")
