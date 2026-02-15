// dark-mode.js - Theme toggle functionality

// Check for saved theme preference
const savedTheme = localStorage.getItem('theme');
if (savedTheme === 'dark') {
    document.body.classList.add('dark-mode');
    updateThemeIcon(true);
}

// Create theme toggle button
function createThemeToggle() {
    const toggle = document.createElement('button');
    toggle.id = 'themeToggle';
    toggle.className = 'theme-toggle';
    toggle.innerHTML = document.body.classList.contains('dark-mode') ? '☀️' : '🌙';
    toggle.setAttribute('aria-label', 'Toggle dark mode');
    
    toggle.addEventListener('click', function() {
        document.body.classList.toggle('dark-mode');
        const isDark = document.body.classList.contains('dark-mode');
        
        // Update icon
        this.innerHTML = isDark ? '☀️' : '🌙';
        
        // Save preference
        localStorage.setItem('theme', isDark ? 'dark' : 'light');
        
        // Optional: Send theme preference to server
        fetch('/api/theme', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
            },
            body: JSON.stringify({ theme: isDark ? 'dark' : 'light' })
        }).catch(err => console.log('Theme preference not saved to server'));
    });
    
    document.body.appendChild(toggle);
}

// Initialize when DOM is ready
document.addEventListener('DOMContentLoaded', function() {
    createThemeToggle();
});

// Update theme icon based on current theme
function updateThemeIcon(isDark) {
    const toggle = document.getElementById('themeToggle');
    if (toggle) {
        toggle.innerHTML = isDark ? '☀️' : '🌙';
    }
}