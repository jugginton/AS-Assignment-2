document.addEventListener('DOMContentLoaded', function() {
    const passwordInput = document.getElementById('password');
    const confirmPasswordInput = document.getElementById('confirmPassword');
    const passwordStrengthDiv = document.getElementById('passwordStrength');
    const matchStatusDiv = document.getElementById('matchStatus');

    if (!passwordInput) return; // Exit if not on reset password page

    // Check password strength
    passwordInput.addEventListener('input', function() {
        const password = this.value;
        const strength = checkPasswordStrength(password);
        displayPasswordStrength(strength, passwordStrengthDiv);
    });

    // Check password match
    if (confirmPasswordInput) {
        confirmPasswordInput.addEventListener('input', function() {
            const matches = passwordInput.value === this.value;
            if (this.value === '') {
                matchStatusDiv.innerHTML = '';
                matchStatusDiv.className = 'form-text text-muted';
            } else if (matches) {
                matchStatusDiv.innerHTML = '<i class="fas fa-check text-success"></i> Passwords match!';
                matchStatusDiv.className = 'form-text text-success';
            } else {
                matchStatusDiv.innerHTML = '<i class="fas fa-times text-danger"></i> Passwords do not match!';
                matchStatusDiv.className = 'form-text text-danger';
            }
        });
    }

    function checkPasswordStrength(password) {
        let strength = 0;
        let feedback = [];

        if (password.length >= 12) strength += 20;
        if (/[A-Z]/.test(password)) strength += 20;
        if (/[a-z]/.test(password)) strength += 20;
        if (/[0-9]/.test(password)) strength += 20;
        
        // Check for special characters - using character class
        if (/[!@#$%^&*()\-_=+[\]{};:'"\\|,.<>/?]/.test(password)) strength += 20;

        if (password.length < 12) feedback.push('At least 12 characters');
        if (!/[A-Z]/.test(password)) feedback.push('Add uppercase letter');
        if (!/[a-z]/.test(password)) feedback.push('Add lowercase letter');
        if (!/[0-9]/.test(password)) feedback.push('Add number');
        if (!/[!@#$%^&*()\-_=+[\]{};:'"\\|,.<>/?]/.test(password)) feedback.push('Add special character');

        return { strength: Math.min(strength, 100), feedback: feedback };
    }

    function displayPasswordStrength(result, container) {
        const strength = result.strength;
        const feedback = result.feedback;
        
        let html = '';
        if (strength > 0) {
            const color = strength < 50 ? '#dc3545' : strength < 80 ? '#ffc107' : '#28a745';
            const label = strength < 50 ? 'Weak' : strength < 80 ? 'Fair' : 'Strong';
            
            html = '<div style="margin-bottom: 8px;">';
            html += '<small class="form-text">Strength: <strong style="color: ' + color + ';">' + label + '</strong></small>';
            html += '</div>';
            html += '<div class="progress" style="height: 6px;">';
            html += '<div class="progress-bar" style="width: ' + strength + '%; background-color: ' + color + ';" role="progressbar"></div>';
            html += '</div>';
            
            if (feedback.length > 0) {
                html += '<small class="form-text text-muted d-block mt-2">Missing: ' + feedback.join(', ') + '</small>';
            }
        }
        
        container.innerHTML = html;
    }
});
