#include "binarylab/build_contract.hpp"

#if defined(_MSVC_LANG)
static_assert(_MSVC_LANG >= 201703L, "The native build requires C++17");
#else
static_assert(__cplusplus >= 201703L, "The native build requires C++17");
#endif
