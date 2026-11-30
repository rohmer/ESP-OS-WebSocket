set(websocket_example_embedded)
if(CONFIG_WEBSOCKET_EXAMPLE_CUSTOM_CA)
    if(NOT EXISTS "${CMAKE_CURRENT_LIST_DIR}/trusted_ca.pem")
        message(FATAL_ERROR "Custom CA selected: place the public CA certificate at examples/websocket/esp_idf/main/trusted_ca.pem")
    endif()
    list(APPEND websocket_example_embedded trusted_ca.pem)
endif()
idf_component_register(SRCS "main.cpp" INCLUDE_DIRS "."
    PRIV_REQUIRES websocket nvs_flash esp_netif esp_event esp_timer protocol_examples_common
    EMBED_TXTFILES ${websocket_example_embedded})
target_compile_features(${COMPONENT_LIB} PRIVATE cxx_std_20)
