/**
 * SafeVault Token Manager - Handles JWT token lifecycle and automatic refresh
 */
class TokenManager {
    constructor() {
        this.accessTokenKey = 'safevault_access_token';
        this.refreshTokenKey = 'safevault_refresh_token';
        this.tokenExpiryKey = 'safevault_token_expiry';
        this.refreshInProgress = false;
        this.refreshPromise = null;
        
        // Configuration
        this.config = {
            refreshThresholdMinutes: 2, // Refresh token 2 minutes before expiry
            maxRetryAttempts: 3,
            retryDelayMs: 1000,
            apiBaseUrl: '/api/token'
        };
        
        // Initialize automatic refresh
        this.initializeAutoRefresh();
        
        // Set up axios interceptors if axios is available
        if (typeof axios !== 'undefined') {
            this.setupAxiosInterceptors();
        }
    }
    
    /**
     * Store token pair after successful authentication
     */
    storeTokens(accessToken, refreshToken, accessTokenExpiresAt, refreshTokenExpiresAt) {
        try {
            // Store tokens securely
            localStorage.setItem(this.accessTokenKey, accessToken);
            localStorage.setItem(this.refreshTokenKey, refreshToken);
            localStorage.setItem(this.tokenExpiryKey, accessTokenExpiresAt);
            localStorage.setItem('safevault_refresh_expiry', refreshTokenExpiresAt);
            
            // Schedule automatic refresh
            this.scheduleTokenRefresh();
            
            console.log('[TokenManager] Tokens stored successfully');
        } catch (error) {
            console.error('[TokenManager] Error storing tokens:', error);
        }
    }
    
    /**
     * Get current access token
     */
    getAccessToken() {
        return localStorage.getItem(this.accessTokenKey);
    }
    
    /**
     * Get current refresh token
     */
    getRefreshToken() {
        return localStorage.getItem(this.refreshTokenKey);
    }
    
    /**
     * Check if access token is expired or about to expire
     */
    isTokenExpiringSoon() {
        const expiryStr = localStorage.getItem(this.tokenExpiryKey);
        if (!expiryStr) return true;
        
        const expiry = new Date(expiryStr);
        const now = new Date();
        const thresholdMs = this.config.refreshThresholdMinutes * 60 * 1000;
        
        return (expiry.getTime() - now.getTime()) <= thresholdMs;
    }
    
    /**
     * Check if user is authenticated (has valid tokens)
     */
    isAuthenticated() {
        const accessToken = this.getAccessToken();
        const refreshToken = this.getRefreshToken();
        
        return !!(accessToken && refreshToken);
    }
    
    /**
     * Refresh access token using refresh token
     */
    async refreshToken() {
        // Prevent concurrent refresh attempts
        if (this.refreshInProgress && this.refreshPromise) {
            console.log('[TokenManager] Refresh already in progress, waiting...');
            return await this.refreshPromise;
        }
        
        this.refreshInProgress = true;
        
        this.refreshPromise = this.performTokenRefresh();
        
        try {
            const result = await this.refreshPromise;
            return result;
        } finally {
            this.refreshInProgress = false;
            this.refreshPromise = null;
        }
    }
    
    /**
     * Perform the actual token refresh operation
     */
    async performTokenRefresh() {
        const refreshToken = this.getRefreshToken();
        
        if (!refreshToken) {
            console.warn('[TokenManager] No refresh token available');
            this.logout();
            return { success: false, error: 'No refresh token' };
        }
        
        let lastError = null;
        
        for (let attempt = 1; attempt <= this.config.maxRetryAttempts; attempt++) {
            try {
                console.log(`[TokenManager] Refresh attempt ${attempt}/${this.config.maxRetryAttempts}`);
                
                const response = await fetch(`${this.config.apiBaseUrl}/refresh`, {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        'X-Requested-With': 'XMLHttpRequest'
                    },
                    body: JSON.stringify({
                        refreshToken: refreshToken
                    })
                });
                
                const data = await response.json();
                
                if (response.ok && data.success) {
                    // Store new tokens
                    this.storeTokens(
                        data.accessToken,
                        data.refreshToken,
                        data.accessTokenExpiresAt,
                        data.refreshTokenExpiresAt
                    );
                    
                    console.log('[TokenManager] Token refresh successful');
                    return { success: true };
                } else {
                    lastError = data.error || 'Token refresh failed';
                    console.warn(`[TokenManager] Refresh attempt ${attempt} failed:`, lastError);
                    
                    // If it's a client error (4xx), don't retry
                    if (response.status >= 400 && response.status < 500) {
                        break;
                    }
                }
            } catch (error) {
                lastError = error.message || 'Network error';
                console.warn(`[TokenManager] Refresh attempt ${attempt} error:`, error);
            }
            
            // Wait before retry (except on last attempt)
            if (attempt < this.config.maxRetryAttempts) {
                await this.delay(this.config.retryDelayMs * attempt);
            }
        }
        
        // All attempts failed
        console.error('[TokenManager] All refresh attempts failed, logging out');
        this.logout();
        return { success: false, error: lastError };
    }
    
    /**
     * Schedule automatic token refresh
     */
    scheduleTokenRefresh() {
        // Clear any existing timeout
        if (this.refreshTimeout) {
            clearTimeout(this.refreshTimeout);
        }
        
        const expiryStr = localStorage.getItem(this.tokenExpiryKey);
        if (!expiryStr) return;
        
        const expiry = new Date(expiryStr);
        const now = new Date();
        const thresholdMs = this.config.refreshThresholdMinutes * 60 * 1000;
        const refreshTime = expiry.getTime() - thresholdMs;
        const delay = Math.max(0, refreshTime - now.getTime());
        
        console.log(`[TokenManager] Token refresh scheduled in ${Math.round(delay / 1000)} seconds`);
        
        this.refreshTimeout = setTimeout(() => {
            console.log('[TokenManager] Automatic token refresh triggered');
            this.refreshToken();
        }, delay);
    }
    
    /**
     * Initialize automatic refresh mechanism
     */
    initializeAutoRefresh() {
        // Schedule refresh if tokens exist
        if (this.isAuthenticated()) {
            this.scheduleTokenRefresh();
        }
        
        // Check token status periodically
        setInterval(() => {
            if (this.isAuthenticated() && this.isTokenExpiringSoon() && !this.refreshInProgress) {
                console.log('[TokenManager] Periodic check triggered token refresh');
                this.refreshToken();
            }
        }, 30000); // Check every 30 seconds
        
        // Handle page visibility changes
        document.addEventListener('visibilitychange', () => {
            if (!document.hidden && this.isAuthenticated() && this.isTokenExpiringSoon()) {
                console.log('[TokenManager] Page visibility change triggered token refresh');
                this.refreshToken();
            }
        });
    }
    
    /**
     * Set up Axios interceptors for automatic token attachment and refresh
     */
    setupAxiosInterceptors() {
        // Request interceptor to add auth header
        axios.interceptors.request.use(
            (config) => {
                const token = this.getAccessToken();
                if (token) {
                    config.headers.Authorization = `Bearer ${token}`;
                }
                return config;
            },
            (error) => {
                return Promise.reject(error);
            }
        );
        
        // Response interceptor to handle 401 errors
        axios.interceptors.response.use(
            (response) => response,
            async (error) => {
                const originalRequest = error.config;
                
                if (error.response?.status === 401 && !originalRequest._retry) {
                    originalRequest._retry = true;
                    
                    console.log('[TokenManager] 401 error, attempting token refresh');
                    const refreshResult = await this.refreshToken();
                    
                    if (refreshResult.success) {
                        // Retry the original request with new token
                        const newToken = this.getAccessToken();
                        originalRequest.headers.Authorization = `Bearer ${newToken}`;
                        return axios(originalRequest);
                    }
                }
                
                return Promise.reject(error);
            }
        );
    }
    
    /**
     * Logout user and clear all tokens
     */
    logout() {
        // Clear tokens
        localStorage.removeItem(this.accessTokenKey);
        localStorage.removeItem(this.refreshTokenKey);
        localStorage.removeItem(this.tokenExpiryKey);
        localStorage.removeItem('safevault_refresh_expiry');
        
        // Clear refresh timeout
        if (this.refreshTimeout) {
            clearTimeout(this.refreshTimeout);
            this.refreshTimeout = null;
        }
        
        console.log('[TokenManager] User logged out, tokens cleared');
        
        // Redirect to login page or emit event
        this.onLogout();
    }
    
    /**
     * Handle logout event (can be overridden)
     */
    onLogout() {
        // Default implementation - redirect to login
        if (window.location.pathname !== '/Identity/Account/Login') {
            window.location.href = '/Identity/Account/Login';
        }
    }
    
    /**
     * Revoke current refresh token
     */
    async revokeToken() {
        const refreshToken = this.getRefreshToken();
        if (!refreshToken) return;
        
        try {
            await fetch(`${this.config.apiBaseUrl}/revoke`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'Authorization': `Bearer ${this.getAccessToken()}`
                },
                body: JSON.stringify({
                    refreshToken: refreshToken
                })
            });
            
            console.log('[TokenManager] Token revoked successfully');
        } catch (error) {
            console.error('[TokenManager] Error revoking token:', error);
        } finally {
            this.logout();
        }
    }
    
    /**
     * Utility function for delays
     */
    delay(ms) {
        return new Promise(resolve => setTimeout(resolve, ms));
    }
    
    /**
     * Get token information
     */
    getTokenInfo() {
        const accessToken = this.getAccessToken();
        const refreshToken = this.getRefreshToken();
        const expiry = localStorage.getItem(this.tokenExpiryKey);
        
        return {
            hasAccessToken: !!accessToken,
            hasRefreshToken: !!refreshToken,
            accessTokenExpiry: expiry ? new Date(expiry) : null,
            isExpiringSoon: this.isTokenExpiringSoon(),
            isAuthenticated: this.isAuthenticated()
        };
    }
}

// Create global instance
window.tokenManager = new TokenManager();

// Export for module systems
if (typeof module !== 'undefined' && module.exports) {
    module.exports = TokenManager;
}