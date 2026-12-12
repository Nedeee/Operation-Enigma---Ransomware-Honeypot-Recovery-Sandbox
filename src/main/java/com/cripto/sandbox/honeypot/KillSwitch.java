package com.cripto.sandbox.honeypot;

import org.springframework.stereotype.Component;

/**
 * Process-wide kill-switch. The first {@link #trip} wins and interrupts the attached attack worker thread.
 */
@Component
public class KillSwitch {

    private final Object lock = new Object();

    private volatile boolean tripped;
    private volatile Thread worker;
    private volatile String triggeredFile;
    private volatile double measuredEntropy;
    private volatile String reason;
    private volatile long trippedAtMs;

    public void reset() {
        synchronized (lock) {
            tripped = false;
            worker = null;
            triggeredFile = null;
            measuredEntropy = 0.0;
            reason = null;
            trippedAtMs = 0L;
        }
    }

    public void attachWorker(Thread workerThread) {
        synchronized (lock) {
            this.worker = workerThread;
        }
    }

    /**
     * @return true only for the call that actually tripped the switch (first caller wins).
     */
    public boolean trip(String file, double entropy, String reasonText) {
        Thread toInterrupt;
        synchronized (lock) {
            if (tripped) {
                return false;
            }
            triggeredFile = file;
            measuredEntropy = entropy;
            reason = reasonText;
            trippedAtMs = System.currentTimeMillis();
            tripped = true;
            toInterrupt = worker;
        }
        if (toInterrupt != null) {
            toInterrupt.interrupt();
        }
        return true;
    }

    public boolean isTripped() {
        return tripped;
    }

    public String getTriggeredFile() {
        return triggeredFile;
    }

    public double getMeasuredEntropy() {
        return measuredEntropy;
    }

    public String getReason() {
        return reason;
    }

    /** Milliseconds between {@code startedAtMs} and the trip, or null if not tripped. */
    public Long computeReactionMs(long startedAtMs) {
        if (!tripped) {
            return null;
        }
        return Math.max(0L, trippedAtMs - startedAtMs);
    }
}
