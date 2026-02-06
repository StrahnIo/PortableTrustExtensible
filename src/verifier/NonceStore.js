const Redis = require('ioredis');

/**
 * NonceStore - Manages nonce storage in Redis to prevent replay attacks
 */
class NonceStore {
    constructor() {
        this.redis = null;
        this.connected = false;
    }

    /**
     * Connect to Redis server
     * @param {string} redisUrl - Redis connection URL (e.g., redis://localhost:6379)
     * @returns {Promise<boolean>} - True if connected, false otherwise
     */
    async connect(redisUrl = 'redis://localhost:6379') {
        try {
            this.redis = new Redis(redisUrl, {
                retryStrategy: (times) => {
                    // Stop retrying after 3 attempts
                    if (times > 3) {
                        return null;
                    }
                    return Math.min(times * 100, 2000);
                },
                maxRetriesPerRequest: 3,
                enableReadyCheck: true,
                lazyConnect: true
            });

            await this.redis.connect();
            this.connected = true;
            return true;
        } catch (error) {
            this.connected = false;
            throw new Error(`Redis connection failed: ${error.message}`);
        }
    }

    /**
     * Check if nonce exists, and set it if not (atomic operation)
     * @param {string} nonce - The nonce to check/set
     * @param {number} expirationTimestamp - Unix timestamp when proof expires
     * @returns {Promise<boolean>} - True if nonce was new (set successfully), false if replay detected
     */
    async checkAndSetNonce(nonce, expirationTimestamp) {
        if (!this.connected || !this.redis) {
            throw new Error('Redis not connected');
        }

        try {
            const key = `ptx:nonce:${nonce}`;
            const now = Math.floor(Date.now() / 1000);
            const ttl = Math.max(0, expirationTimestamp - now);

            // SET with NX (only set if not exists) and EX (expiration in seconds)
            // Returns 'OK' if set, null if key already exists
            const result = await this.redis.set(key, now.toString(), 'NX', 'EX', ttl);

            return result === 'OK'; // True if nonce was new, false if replay
        } catch (error) {
            throw new Error(`Nonce check failed: ${error.message}`);
        }
    }

    /**
     * Check if currently connected to Redis
     * @returns {boolean}
     */
    isConnected() {
        return this.connected && this.redis && this.redis.status === 'ready';
    }

    /**
     * Disconnect from Redis
     * @returns {Promise<void>}
     */
    async disconnect() {
        if (this.redis) {
            try {
                await this.redis.quit();
            } catch (error) {
                // Force disconnect if quit fails
                this.redis.disconnect();
            }
            this.redis = null;
            this.connected = false;
        }
    }
}

module.exports = NonceStore;
