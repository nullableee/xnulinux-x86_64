// SPDX-License-Identifier: APSL-2.0
//
// Standalone host-only model of a volatile virtual RTC. It is intentionally
// isolated from XNU, FKI, system time, and all production code. Only synthetic
// samples are supplied. Nothing here changes the live hosted UTC path.
//
// The OSS IORTC interface permits GMT/UTC reads and void setters. These
// status-returning *model* methods test possible internal validation before
// any future interface design; they do not imply an IORTC error return.
// Neither an alarm deadline/delivery contract nor persistent RTC storage is
// specified by IORTCController.h, so neither is implemented. No readiness
// resource, user client, platform function, or hardware is modeled.

#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <mutex>
#include <thread>
#include <vector>

namespace test_only {

constexpr std::uint64_t max_sec =
    static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max());
constexpr std::uint32_t ns_per_sec = 1000000000U;
using wide = __int128;

struct Stamp {
    std::uint64_t sec;
    std::uint32_t ns;

    friend bool operator==(Stamp lhs, Stamp rhs) noexcept
    {
        return lhs.sec == rhs.sec && lhs.ns == rhs.ns;
    }
};

enum class Status {
    ok,
    not_started,
    already_started,
    invalid_stamp,
    unavailable,
    out_of_range,
    unsupported,
};

// The callback is a synthetic dependency, with no system clock access.
// It must be non-reentrant and must not invoke this model. The model samples
// while holding its own mutex, ordering reads, sets and lifetime changes.
using ReadSample = bool (*)(void *, Stamp &) noexcept;

class RealtimeModel final {
public:
    explicit RealtimeModel(ReadSample sample, void *ctx)
        : sample_(sample), ctx_(ctx)
    {}

    Status start()
    {
        const std::lock_guard<std::mutex> lock(mu_);
        if (running_)
            return Status::already_started;
        Stamp actual{};
        const Status status = sample_locked(actual);
        if (status != Status::ok)
            return status;
        offset_ = 0;
        running_ = true;
        return Status::ok;
    }

    Status stop()
    {
        const std::lock_guard<std::mutex> lock(mu_);
        if (!running_)
            return Status::not_started;
        running_ = false;
        offset_ = 0;
        return Status::ok;
    }

    Status read_utc(Stamp &out)
    {
        const std::lock_guard<std::mutex> lock(mu_);
        if (!running_)
            return Status::not_started;
        Stamp actual{};
        const Status status = sample_locked(actual);
        if (status != Status::ok)
            return status;
        const wide result = as_ns(actual) + offset_;
        if (result < 0 || result > max_ns())
            return Status::out_of_range;
        // Publish only after all checks. No loss of nanosecond precision.
        out = {static_cast<std::uint64_t>(result / ns_per_sec),
               static_cast<std::uint32_t>(result % ns_per_sec)};
        return Status::ok;
    }

    Status read_gmt(std::int64_t &out)
    {
        Stamp fresh{};
        const Status status = read_utc(fresh);
        if (status == Status::ok)
            out = static_cast<std::int64_t>(fresh.sec);
        return status;
    }

    Status set_utc(Stamp desired)
    {
        const std::lock_guard<std::mutex> lock(mu_);
        if (!running_)
            return Status::not_started;
        if (!valid(desired))
            return Status::invalid_stamp;
        Stamp actual{};
        const Status status = sample_locked(actual);
        if (status != Status::ok)
            return status;
        // A volatile guest-local offset, never a request to change the
        // source. A later source step is visible in this simulated RTC.
        offset_ = as_ns(desired) - as_ns(actual);
        return Status::ok;
    }

    Status set_gmt(std::int64_t sec)
    {
        if (sec < 0)
            return Status::invalid_stamp;
        return set_utc({static_cast<std::uint64_t>(sec), 0});
    }

    Status alarm_enable(std::uint32_t /* opaque message */) const noexcept
    {
        // A void IORTC method exists, but no public alarm contract can be
        // derived here. Never imply success, schedule anything, or set state.
        return Status::unsupported;
    }

    Status monotonic_offset(std::int64_t & /* untouched */) const noexcept
    {
        return Status::unsupported;
    }

    Status set_monotonic_offset(std::int64_t /* unused */) const noexcept
    {
        return Status::unsupported;
    }

    Status monotonic_timestamp(std::uint64_t & /* untouched */,
                               std::uint64_t & /* untouched */) const noexcept
    {
        return Status::unsupported;
    }

private:
    static constexpr bool valid(Stamp s) noexcept
    {
        return s.sec <= max_sec && s.ns < ns_per_sec;
    }

    static constexpr wide as_ns(Stamp s) noexcept
    {
        return static_cast<wide>(s.sec) * ns_per_sec + s.ns;
    }

    static constexpr wide max_ns() noexcept
    {
        return as_ns({max_sec, ns_per_sec - 1});
    }

    Status sample_locked(Stamp &out) const
    {
        Stamp tmp{};
        if (!sample_ || !sample_(ctx_, tmp))
            return Status::unavailable;
        if (!valid(tmp))
            return Status::invalid_stamp;
        out = tmp;
        return Status::ok;
    }

    ReadSample sample_;
    void *ctx_;
    std::mutex mu_;
    bool running_ = false;
    wide offset_ = 0;
};

class FixtureSource final {
public:
    static bool read(void *ctx, Stamp &out) noexcept
    {
        auto &self = *static_cast<FixtureSource *>(ctx);
        const std::lock_guard<std::mutex> lock(self.mu_);
        ++self.calls_;
        out = self.stamp_; // may be invalid even if callback claims success
        return self.available_;
    }

    void inject(Stamp stamp, bool available = true)
    {
        const std::lock_guard<std::mutex> lock(mu_);
        stamp_ = stamp;
        available_ = available;
    }

    std::uint64_t calls()
    {
        const std::lock_guard<std::mutex> lock(mu_);
        return calls_;
    }

    Stamp inspect()
    {
        const std::lock_guard<std::mutex> lock(mu_);
        return stamp_;
    }

private:
    std::mutex mu_;
    Stamp stamp_{};
    bool available_ = true;
    std::uint64_t calls_ = 0;
};

static std::uint64_t checks = 0;
#define CHECK(...) do {                                                      \
    ++checks;                                                                \
    if (!(__VA_ARGS__)) {                                                     \
        std::cerr << "FAIL line " << __LINE__ << ": " #__VA_ARGS__ << '\n';   \
        std::abort();                                                        \
    }                                                                        \
} while (false)

void lifecycle_and_failures()
{
    FixtureSource source;
    RealtimeModel clock(FixtureSource::read, &source);
    constexpr Stamp sentinel{23, 456};
    Stamp out = sentinel;
    CHECK(clock.read_utc(out) == Status::not_started && out == sentinel);
    CHECK(clock.set_utc({1, 0}) == Status::not_started);
    CHECK(clock.stop() == Status::not_started);
    CHECK(source.calls() == 0);

    source.inject({200, 999999999}, false);
    CHECK(clock.start() == Status::unavailable);
    CHECK(clock.read_utc(out) == Status::not_started && out == sentinel);
    source.inject({max_sec + 1, 0});
    CHECK(clock.start() == Status::invalid_stamp);
    source.inject({200, ns_per_sec});
    CHECK(clock.start() == Status::invalid_stamp);
    source.inject({200, 999999999});
    CHECK(clock.start() == Status::ok);
    const auto after_start = source.calls();
    CHECK(clock.start() == Status::already_started);
    CHECK(source.calls() == after_start);
    CHECK(clock.read_utc(out) == Status::ok && out == Stamp{200, 999999999});
    std::int64_t gmt = -1;
    CHECK(clock.read_gmt(gmt) == Status::ok && gmt == 200);

    CHECK(clock.set_utc({400, 7}) == Status::ok);
    CHECK(source.inspect() == Stamp{200, 999999999});
    CHECK(clock.read_utc(out) == Status::ok && out == Stamp{400, 7});
    // Exactly one nanosecond across a source second boundary.
    source.inject({201, 0});
    CHECK(clock.read_utc(out) == Status::ok && out == Stamp{400, 8});
    // Source steps in either direction are visible; this is NOT monotonic.
    source.inject({200, 999999998});
    CHECK(clock.read_utc(out) == Status::ok && out == Stamp{400, 6});

    const auto before_bad_set = source.calls();
    CHECK(clock.set_utc({999, ns_per_sec}) == Status::invalid_stamp);
    CHECK(clock.set_utc({max_sec + 1, 0}) == Status::invalid_stamp);
    CHECK(clock.set_gmt(-1) == Status::invalid_stamp);
    CHECK(source.calls() == before_bad_set);
    CHECK(clock.read_utc(out) == Status::ok && out == Stamp{400, 6});

    out = sentinel;
    source.inject({900, 0}, false);
    CHECK(clock.read_utc(out) == Status::unavailable && out == sentinel);
    CHECK(clock.set_utc({1, 8}) == Status::unavailable);
    gmt = -1;
    CHECK(clock.read_gmt(gmt) == Status::unavailable && gmt == -1);
    source.inject({200, ns_per_sec});
    CHECK(clock.read_utc(out) == Status::invalid_stamp && out == sentinel);
    CHECK(clock.set_utc({1, 8}) == Status::invalid_stamp);
    source.inject({200, 999999999});
    CHECK(clock.read_utc(out) == Status::ok && out == Stamp{400, 7});

    const auto before_unsupported = source.calls();
    std::int64_t offset = -5;
    std::uint64_t usecs = 77, timestamp = 88;
    CHECK(clock.alarm_enable(0) == Status::unsupported);
    CHECK(clock.alarm_enable(UINT32_MAX) == Status::unsupported);
    CHECK(clock.monotonic_offset(offset) == Status::unsupported && offset == -5);
    CHECK(clock.set_monotonic_offset(123) == Status::unsupported);
    CHECK(clock.monotonic_timestamp(usecs, timestamp) == Status::unsupported
          && usecs == 77 && timestamp == 88);
    CHECK(source.calls() == before_unsupported);
    CHECK(clock.read_utc(out) == Status::ok && out == Stamp{400, 7});

    CHECK(clock.set_gmt(33) == Status::ok);
    CHECK(clock.read_utc(out) == Status::ok && out == Stamp{33, 0});
    CHECK(clock.stop() == Status::ok);
    out = sentinel;
    CHECK(clock.read_utc(out) == Status::not_started && out == sentinel);
    CHECK(clock.start() == Status::ok); // no persistence across lifetime
    CHECK(clock.read_utc(out) == Status::ok && out == source.inspect());
    CHECK(clock.stop() == Status::ok);

    RealtimeModel missing(nullptr, nullptr);
    CHECK(missing.start() == Status::unavailable);
}

void boundaries()
{
    FixtureSource source;
    constexpr Stamp max{max_sec, ns_per_sec - 1};
    constexpr Stamp min{0, 0};
    constexpr Stamp sentinel{777, 888};
    RealtimeModel clock(FixtureSource::read, &source);
    Stamp out = sentinel;
    std::int64_t gmt = -1;

    source.inject(min);
    CHECK(clock.start() == Status::ok);
    CHECK(clock.read_utc(out) == Status::ok && out == min);
    CHECK(clock.set_utc(max) == Status::ok);
    CHECK(clock.read_utc(out) == Status::ok && out == max);
    CHECK(clock.read_gmt(gmt) == Status::ok
          && gmt == std::numeric_limits<std::int64_t>::max());
    source.inject({0, 1});
    out = sentinel;
    CHECK(clock.read_utc(out) == Status::out_of_range && out == sentinel);
    gmt = -1;
    CHECK(clock.read_gmt(gmt) == Status::out_of_range && gmt == -1);
    source.inject(min);
    CHECK(clock.read_utc(out) == Status::ok && out == max);

    source.inject(max);
    CHECK(clock.set_utc(min) == Status::ok);
    CHECK(clock.read_utc(out) == Status::ok && out == min);
    source.inject({max_sec, ns_per_sec - 2});
    out = sentinel;
    CHECK(clock.read_utc(out) == Status::out_of_range && out == sentinel);
    source.inject(max);
    CHECK(clock.read_utc(out) == Status::ok && out == min);

    CHECK(clock.set_utc({0, 1}) == Status::ok);
    source.inject({max_sec, ns_per_sec - 2});
    CHECK(clock.read_utc(out) == Status::ok && out == min);
    CHECK(clock.stop() == Status::ok);
}

void concurrency()
{
    FixtureSource source;
    constexpr Stamp source_stamp{1000, 321};
    constexpr Stamp a{2, 345678901};
    constexpr Stamp b{max_sec - 1, 987654321};
    source.inject(source_stamp);
    RealtimeModel clock(FixtureSource::read, &source);
    CHECK(clock.start() == Status::ok);
    CHECK(clock.set_utc(a) == Status::ok);

    // Independent reader threads may see either complete state before/after
    // a concurrent set; mixtures or failed operations are never acceptable.
    // No claim about interrupt-time locking or kernel SMP is implied.
    constexpr int loops = 750;
    std::atomic<bool> go{false};
    std::atomic<unsigned> failures{0}, reads{0}, writes{0};
    std::vector<std::thread> actors;
    actors.emplace_back([&]{
        while (!go.load(std::memory_order_acquire))
            std::this_thread::yield();
        for (int i = 0; i < loops; ++i) {
            if (clock.set_utc(i & 1 ? a : b) != Status::ok)
                ++failures;
            ++writes;
        }
    });
    for (int n = 0; n < 4; ++n) {
        actors.emplace_back([&]{
            while (!go.load(std::memory_order_acquire))
                std::this_thread::yield();
            for (int i = 0; i < loops; ++i) {
                Stamp out{};
                if (clock.read_utc(out) != Status::ok ||
                    (!(out == a) && !(out == b)))
                    ++failures;
                ++reads;
            }
        });
    }
    go.store(true, std::memory_order_release);
    for (auto &actor : actors)
        actor.join();
    CHECK(failures == 0);
    CHECK(reads == 4 * loops && writes == loops);
    CHECK(source.inspect() == source_stamp);

    // Stop/start races are modeled as serialized operations, and a stopped
    // read has no output. Each subsequent lifetime resets the local offset.
    constexpr Stamp sentinel{47, 11};
    failures = 0;
    go = false;
    actors.clear();
    actors.emplace_back([&]{
        while (!go.load(std::memory_order_acquire))
            std::this_thread::yield();
        for (int i = 0; i < loops; ++i) {
            if (clock.stop() != Status::ok || clock.start() != Status::ok)
                ++failures;
        }
    });
    for (int n = 0; n < 4; ++n) {
        actors.emplace_back([&]{
            while (!go.load(std::memory_order_acquire))
                std::this_thread::yield();
            for (int i = 0; i < loops; ++i) {
                Stamp out = sentinel;
                const Status status = clock.read_utc(out);
                if (status == Status::not_started) {
                    if (!(out == sentinel))
                        ++failures;
                } else if (status != Status::ok ||
                           (!(out == source_stamp) && !(out == a))) {
                    ++failures;
                }
            }
        });
    }
    go.store(true, std::memory_order_release);
    for (auto &actor : actors)
        actor.join();
    CHECK(failures == 0);
    Stamp out{};
    CHECK(clock.read_utc(out) == Status::ok && out == source_stamp);
    CHECK(clock.stop() == Status::ok);
    std::cout << "Concurrent model calls: " << 2 * 4 * loops
              << " reads, " << loops << " sets, "
              << loops << " stop/start pairs\n";
}

} // namespace test_only

int main()
{
    test_only::lifecycle_and_failures();
    test_only::boundaries();
    test_only::concurrency();
    std::cout << "PASS " << test_only::checks
              << " sequential/aggregate checks (synthetic RTC model only)\n";
}
