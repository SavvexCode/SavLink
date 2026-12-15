#pragma once

namespace savlink::network
{
    // Announces this running process and listens for SavLink peers for a bounded time.
    // Discovery is unauthenticated; a discovered peer must still be paired securely.
    void run_discovery(unsigned int duration_seconds);
}
