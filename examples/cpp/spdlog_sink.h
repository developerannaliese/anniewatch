/*
 * anniewatch sink for spdlog
 *
 * Usage:
 *   #include "spdlog_sink.h"
 *   auto sink = std::make_shared<annie::SpdlogSink>();
 *   auto logger = std::make_shared<spdlog::logger>("app", sink);
 *   spdlog::set_default_logger(logger);
 *
 *   spdlog::error("db timeout");  // flows into anniewatch
 */
#pragma once

#include "../../include/anniewatch.h"

// Only include if spdlog is available
#ifdef SPDLOG_VERSION
#include <spdlog/sinks/base_sink.h>

namespace annie {

template<typename Mutex>
class SpdlogSinkT : public spdlog::sinks::base_sink<Mutex> {
protected:
    void sink_it_(const spdlog::details::log_msg& msg) override {
        Level level = INFO;
        switch (msg.level) {
            case spdlog::level::trace:
            case spdlog::level::debug: level = DEBUG; break;
            case spdlog::level::info:  level = INFO; break;
            case spdlog::level::warn:  level = WARN; break;
            case spdlog::level::err:   level = ERROR; break;
            case spdlog::level::critical: level = FATAL; break;
            default: break;
        }
        std::string payload(msg.payload.data(), msg.payload.size());
        annie::log(level, payload);
    }

    void flush_() override {}
};

using SpdlogSink = SpdlogSinkT<std::mutex>;

} // namespace annie

#endif // SPDLOG_VERSION
