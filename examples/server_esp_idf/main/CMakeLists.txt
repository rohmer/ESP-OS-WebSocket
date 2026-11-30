idf_component_register(SRCS "main.cpp" INCLUDE_DIRS "."
    PRIV_REQUIRES websocket nvs_flash esp_netif esp_event esp_timer protocol_examples_common)
target_compile_features(${COMPONENT_LIB} PRIVATE cxx_std_20)
