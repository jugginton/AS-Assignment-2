// Main Site JavaScript

document.addEventListener('DOMContentLoaded', function () {
    // Initialize tooltips and popovers if using Bootstrap
    initializeBootstrapComponents();

    // Add form validation
    setupFormValidation();

    // Setup CSRF protection
    setupCsrfProtection();

    // Add password visibility toggle
    setupPasswordVisibility();
});

/**
 * Initialize Bootstrap components
 */
function initializeBootstrapComponents() {
    // Initialize tooltips
    const tooltipTriggerList = [].slice.call(document.querySelectorAll('[data-bs-toggle="tooltip"]'));
    tooltipTriggerList.map(function (tooltipTriggerEl) {
        return new bootstrap.Tooltip(tooltipTriggerEl);
    });

    // Initialize popovers
    const popoverTriggerList = [].slice.call(document.querySelectorAll('[data-bs-toggle="popover"]'));
    popoverTriggerList.map(function (popoverTriggerEl) {
        return new bootstrap.Popover(popoverTriggerEl);
    });
}

/**
 * Setup form validation
 */
function setupFormValidation() {
    // Get all forms with novalidate class
    const forms = document.querySelectorAll('form[novalidate]');

    forms.forEach(form => {
        form.addEventListener('submit', function (e) {
            if (form.checkValidity() === false) {
                e.preventDefault();
                e.stopPropagation();
            }
            form.classList.add('was-validated');
        }, false);
    });
}

/**
 * Setup CSRF protection
 */
function setupCsrfProtection() {
    // Add CSRF token to AJAX requests
    const token = document.querySelector('input[name="__RequestVerificationToken"]');
    if (token) {
        // Store token for AJAX requests
        window.csrfToken = token.value;
    }
}

/**
 * Setup password visibility toggle
 */
function setupPasswordVisibility() {
    const toggleButtons = document.querySelectorAll('.btn-toggle-password');

    toggleButtons.forEach(button => {
        button.addEventListener('click', function () {
            const input = this.previousElementSibling;
            if (input.type === 'password') {
                input.type = 'text';
                this.innerHTML = '<i class="fas fa-eye-slash"></i>';
            } else {
                input.type = 'password';
                this.innerHTML = '<i class="fas fa-eye"></i>';
            }
        });
    });
}

/**
 * Check password strength
 * @param {string} password - The password to check
 * @returns {object} - Strength result
 */
function checkPasswordStrength(password) {
    const result = {
        score: 0,
        feedback: [],
        isStrong: false
    };

    if (!password) return result;

    // Length check
    if (password.length >= 12) result.score += 20;
    else result.feedback.push('At least 12 characters');

    // Lowercase check
    if (/[a-z]/.test(password)) result.score += 20;
    else result.feedback.push('At least one lowercase letter');

    // Uppercase check
    if (/[A-Z]/.test(password)) result.score += 20;
    else result.feedback.push('At least one uppercase letter');

    // Number check
    if (/[0-9]/.test(password)) result.score += 20;
    else result.feedback.push('At least one number');

    // Special character check
    if (/[!@#$%^&*()_+\-=\[\]{};':"",.<>?\/\\|`~]/.test(password)) result.score += 20;
    else result.feedback.push('At least one special character');

    result.isStrong = result.score === 100;
    return result;
}

/**
 * Format date to local string
 * @param {Date} date - The date to format
 * @returns {string} - Formatted date
 */
function formatDate(date) {
    const options = { year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' };
    return new Date(date).toLocaleDateString('en-GB', options);
}

/**
 * Show alert notification
 * @param {string} message - The message to show
 * @param {string} type - The alert type (success, danger, warning, info)
 * @param {number} duration - Duration in milliseconds (0 = persistent)
 */
function showAlert(message, type = 'info', duration = 5000) {
    const alertDiv = document.createElement('div');
    alertDiv.className = `alert alert-${type} alert-dismissible fade show`;
    alertDiv.role = 'alert';
    alertDiv.innerHTML = `
        ${message}
        <button type="button" class="btn-close" data-bs-dismiss="alert" aria-label="Close"></button>
    `;

    // Insert at the top of the container
    const container = document.querySelector('.container-main') || document.body;
    container.insertBefore(alertDiv, container.firstChild);

    if (duration > 0) {
        setTimeout(() => {
            alertDiv.remove();
        }, duration);
    }
}

/**
 * Sanitize HTML input
 * @param {string} html - The HTML to sanitize
 * @returns {string} - Sanitized HTML
 */
function sanitizeHtml(html) {
    const div = document.createElement('div');
    div.textContent = html;
    return div.innerHTML;
}

/**
 * Make AJAX request with CSRF token
 * @param {string} url - The URL to request
 * @param {string} method - The HTTP method
 * @param {object} data - The data to send
 * @returns {Promise} - The fetch promise
 */
function makeAjaxRequest(url, method = 'GET', data = null) {
    const options = {
        method: method,
        headers: {
            'Content-Type': 'application/json',
            'X-CSRF-TOKEN': window.csrfToken || ''
        }
    };

    if (data && method !== 'GET') {
        options.body = JSON.stringify(data);
    }

    return fetch(url, options)
        .then(response => {
            if (!response.ok) {
                throw new Error(`HTTP error! status: ${response.status}`);
            }
            return response.json();
        })
        .catch(error => {
            console.error('AJAX error:', error);
            showAlert('An error occurred. Please try again.', 'danger');
            throw error;
        });
}

/**
 * Validate email format
 * @param {string} email - The email to validate
 * @returns {boolean} - True if valid
 */
function isValidEmail(email) {
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    return emailRegex.test(email);
}

/**
 * Validate NRIC format
 * @param {string} nric - The NRIC to validate
 * @returns {boolean} - True if valid
 */
function isValidNRIC(nric) {
    const nricRegex = /^[STG]\d{7}[A-Z]$/i;
    return nricRegex.test(nric);
}

/**
 * Get device fingerprint
 * @returns {Promise<string>} - Device fingerprint
 */
async function getDeviceFingerprint() {
    const userAgent = navigator.userAgent;
    const language = navigator.language;
    const timezone = Intl.DateTimeFormat().resolvedOptions().timeZone;
    const fingerprint = `${userAgent}|${language}|${timezone}`;

    // Simple hash - in production use crypto.subtle.digest
    return btoa(fingerprint);
}

/**
 * Handle session timeout
 */
function handleSessionTimeout() {
    const warningMinutes = 5;
    const sessionTimeout = 30; // minutes

    setInterval(() => {
        const lastActivity = sessionStorage.getItem('lastActivity');
        if (lastActivity) {
            const now = Date.now();
            const elapsedMinutes = (now - parseInt(lastActivity)) / 1000 / 60;

            if (elapsedMinutes >= sessionTimeout) {
                window.location.href = '/Auth/Login?expired=true';
            } else if (elapsedMinutes >= (sessionTimeout - warningMinutes)) {
                showAlert('Your session will expire in 5 minutes due to inactivity.', 'warning', 0);
            }
        }
    }, 60000); // Check every minute
}

/**
 * Update last activity timestamp
 */
document.addEventListener('mousemove', () => {
    sessionStorage.setItem('lastActivity', Date.now());
});

document.addEventListener('keypress', () => {
    sessionStorage.setItem('lastActivity', Date.now());
});

// Export functions for use in other scripts
window.AceAgency = {
    checkPasswordStrength,
    showAlert,
    makeAjaxRequest,
    isValidEmail,
    isValidNRIC,
    sanitizeHtml,
    formatDate,
    getDeviceFingerprint,
    handleSessionTimeout
};
