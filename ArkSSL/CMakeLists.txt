# Build BearSSL static library for PSP MIPS32 (Allegrex)
file(GLOB BEARSSL_SRCS
   "${BEARSSL_SOURCE_DIR}/src/settings.c"
   "${BEARSSL_SOURCE_DIR}/src/aead/*.c"
   "${BEARSSL_SOURCE_DIR}/src/codec/*.c"
   "${BEARSSL_SOURCE_DIR}/src/ec/*.c"
   "${BEARSSL_SOURCE_DIR}/src/hash/*.c"
   "${BEARSSL_SOURCE_DIR}/src/int/*.c"
   "${BEARSSL_SOURCE_DIR}/src/kdf/*.c"
   "${BEARSSL_SOURCE_DIR}/src/mac/*.c"
   "${BEARSSL_SOURCE_DIR}/src/rand/*.c"
   "${BEARSSL_SOURCE_DIR}/src/rsa/*.c"
   "${BEARSSL_SOURCE_DIR}/src/ssl/*.c"
   "${BEARSSL_SOURCE_DIR}/src/symcipher/*.c"
   "${BEARSSL_SOURCE_DIR}/src/x509/*.c"
)

add_library(bearssl STATIC ${BEARSSL_SRCS})
target_include_directories(bearssl
   PUBLIC "${BEARSSL_SOURCE_DIR}/inc"
   PRIVATE "${BEARSSL_SOURCE_DIR}/src"
)
target_compile_options(bearssl PRIVATE
   -std=c99
   -Os
   -G0
   -fno-pic
   -ffunction-sections
   -fdata-sections
   -DBR_64=0
   -DBR_LE_UNALIGNED=0
   -DBR_USE_URANDOM=0
   -DBR_USE_GETENTROPY=0
   -DBR_USE_UNIX_TIME=0
)

# User-mode TLS 1.2 PRX module (loaded on demand, zero Kernel P1 footprint)
add_prx_module(arkssl exports.exp)

target_sources(arkssl PRIVATE
   src/ark_ssl.c
   src/http_shim.c
)

target_compile_options(arkssl PRIVATE
   ${COMPILE_OPS}
   -ffunction-sections
   -fdata-sections
)

target_include_directories(arkssl PRIVATE
   include
   "${BEARSSL_SOURCE_DIR}/inc"
)

target_link_options(arkssl PRIVATE
   -Wl,--gc-sections
   -Wl,--undefined=module_info
   -Wl,--undefined=arkSslInit
   -Wl,--undefined=arkSslEnd
   -Wl,--undefined=arkSslConnect
   -Wl,--undefined=arkSslRead
   -Wl,--undefined=arkSslWrite
   -Wl,--undefined=arkSslClose
   -Wl,--undefined=arkSslGetLastError
   -Wl,--undefined=arkSslHookHttp
)

target_link_libraries(arkssl PRIVATE
   -nostartfiles
   -nodefaultlibs
   bearssl
   pspsystemctrl_user
   pspsysc_user
   gcc
   pspnet_inet
   pspnet_resolver
   psprtc
   pspmodinfo
   pspuser
)
