// Password strength checker for registration form - NO jQuery required!
function checkPasswordStrength(password) {
    console.log('Password strength check triggered. Password length:', password.length);
    
    const strengthBar = document.getElementById('passwordStrengthBar');
    const strengthText = document.getElementById('passwordStrengthText');
    
    if (!strengthBar || !strengthText) {
        console.error('Password strength elements not found!');
        return;
    }
    
    if (password.length === 0) {
        // Empty password
        strengthBar.style.width = '0%';
        strengthBar.style.background = 'linear-gradient(90deg, #dc3545, #dc3545)';
        strengthText.innerHTML = '<small class="text-muted">Start typing to see strength</small>';
        console.log('Password empty, resetting bar');
        return;
    }

    let strength = 0;
    const errors = [];

    // Check length (0-20 points)
    if (password.length >= 12) {
        strength += 20;
    } else if (password.length >= 8) {
        strength += 10;
    }

    // Check lowercase (0-15 points)
    if (/[a-z]/.test(password)) {
        strength += 15;
    } else {
        errors.push('lowercase letter');
    }

    // Check uppercase (0-15 points)
    if (/[A-Z]/.test(password)) {
        strength += 15;
    } else {
        errors.push('uppercase letter');
    }

    // Check numbers (0-15 points)
    if (/[0-9]/.test(password)) {
        strength += 15;
    } else {
        errors.push('number');
    }

    // Check special characters (0-20 points)
    const specialChars = '!@#$%^&*()_+-=[]{};\'"\\|,.<>/?';
    let hasSpecial = false;
    for (let i = 0; i < specialChars.length; i++) {
        if (password.indexOf(specialChars[i]) >= 0) {
            hasSpecial = true;
            break;
        }
    }
    if (hasSpecial) {
        strength += 20;
    } else {
        errors.push('special character');
    }

    console.log('Strength score:', strength, 'Errors:', errors);

    // Determine strength level
    let strengthLevel = '';
    let strengthGradient = '';
    let strengthMessage = '';
    let textColorClass = '';

    if (strength >= 80) {
        strengthLevel = 'strong';
        strengthGradient = 'linear-gradient(90deg, #28a745, #218838)';
        strengthMessage = '? Strong Password';
        if (errors.length === 0) {
            strengthMessage += ' - Ready to use!';
        }
        textColorClass = 'text-success';
    } else if (strength >= 50) {
        strengthLevel = 'fair';
        strengthGradient = 'linear-gradient(90deg, #ffc107, #ffb300)';
        strengthMessage = '? Fair Password - Missing: ' + errors.join(', ');
        textColorClass = 'text-warning';
    } else {
        strengthLevel = 'weak';
        strengthGradient = 'linear-gradient(90deg, #dc3545, #c82333)';
        strengthMessage = '? Weak Password - Missing: ' + errors.join(', ');
        textColorClass = 'text-danger';
    }

    // Update the bar with visible size and color
    strengthBar.style.width = strength + '%';
    strengthBar.style.background = strengthGradient;
    strengthBar.style.transition = 'all 0.3s ease';

    console.log('Bar updated - Width:', strength + '%', 'Level:', strengthLevel);

    // Update the text
    strengthText.innerHTML = '<small class="' + textColorClass + '">' + strengthMessage + '</small>';
}

// Initialize on page load - NO jQuery needed!
document.addEventListener('DOMContentLoaded', function () {
    console.log('Page loaded - initializing password strength checker');
    
    const passwordField = document.getElementById('password');
    console.log('Password field found:', passwordField !== null);
    
    if (passwordField) {
        passwordField.addEventListener('input', function () {
            checkPasswordStrength(this.value);
        });
        console.log('Event listener attached to password field');
    } else {
        console.log('ERROR: Password field not found!');
    }
});
