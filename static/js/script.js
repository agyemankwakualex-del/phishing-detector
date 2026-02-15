// script.js - Client-side JavaScript
document.addEventListener('DOMContentLoaded', function() {
    // Form switching between email and URL
    const emailTextarea = document.getElementById('emailContent');
    const urlInput = document.getElementById('urlInput');
    const checkEmailBtn = document.getElementById('checkEmail');
    const checkUrlBtn = document.getElementById('checkUrl');
    
    if (checkEmailBtn && checkUrlBtn) {
        checkEmailBtn.addEventListener('click', function() {
            urlInput.style.display = 'none';
            emailTextarea.style.display = 'block';
            checkEmailBtn.classList.add('active');
            checkUrlBtn.classList.remove('active');
        });
        
        checkUrlBtn.addEventListener('click', function() {
            emailTextarea.style.display = 'none';
            urlInput.style.display = 'block';
            checkUrlBtn.classList.add('active');
            checkEmailBtn.classList.remove('active');
        });
    }
    
    // Form validation
    const form = document.getElementById('phishingForm');
    if (form) {
        form.addEventListener('submit', function(e) {
            const emailContent = document.getElementById('email_content');
            const url = document.getElementById('url');
            
            if (!emailContent.value.trim() && !url.value.trim()) {
                e.preventDefault();
                alert('Please enter either email content or URL');
                return false;
            }
            
            // Show loading state
            const submitBtn = form.querySelector('button[type="submit"]');
            const originalText = submitBtn.innerHTML;
            submitBtn.innerHTML = '<span class="spinner"></span> Analyzing...';
            submitBtn.disabled = true;
            
            // Re-enable button if form doesn't submit (for demo)
            setTimeout(() => {
                submitBtn.innerHTML = originalText;
                submitBtn.disabled = false;
            }, 3000);
        });
    }
    
    // Real-time URL validation
    const urlField = document.getElementById('url');
    if (urlField) {
        urlField.addEventListener('input', function() {
            const url = this.value.trim();
            if (url && !url.startsWith('http://') && !url.startsWith('https://')) {
                this.style.borderColor = '#ffc107';
            } else {
                this.style.borderColor = '';
            }
        });
    }
    
    // Copy to clipboard functionality
    const copyBtns = document.querySelectorAll('.copy-btn');
    copyBtns.forEach(btn => {
        btn.addEventListener('click', function() {
            const text = this.getAttribute('data-copy');
            navigator.clipboard.writeText(text).then(() => {
                const original = this.innerHTML;
                this.innerHTML = '✓ Copied!';
                setTimeout(() => {
                    this.innerHTML = original;
                }, 2000);
            });
        });
    });
    
    // Toggle advanced options
    const advancedToggle = document.getElementById('advancedToggle');
    const advancedOptions = document.getElementById('advancedOptions');
    
    if (advancedToggle && advancedOptions) {
        advancedToggle.addEventListener('click', function() {
            if (advancedOptions.style.display === 'none') {
                advancedOptions.style.display = 'block';
                this.innerHTML = 'Hide Advanced Options ▲';
            } else {
                advancedOptions.style.display = 'none';
                this.innerHTML = 'Show Advanced Options ▼';
            }
        });
    }
    
    // Initialize tooltips
    const tooltips = document.querySelectorAll('[data-tooltip]');
    tooltips.forEach(element => {
        element.addEventListener('mouseenter', function() {
            const tooltip = document.createElement('div');
            tooltip.className = 'tooltip';
            tooltip.textContent = this.getAttribute('data-tooltip');
            tooltip.style.position = 'absolute';
            tooltip.style.background = 'rgba(0,0,0,0.8)';
            tooltip.style.color = 'white';
            tooltip.style.padding = '5px 10px';
            tooltip.style.borderRadius = '4px';
            tooltip.style.fontSize = '12px';
            tooltip.style.zIndex = '1000';
            
            const rect = this.getBoundingClientRect();
            tooltip.style.top = (rect.top - 30) + 'px';
            tooltip.style.left = (rect.left + rect.width/2) + 'px';
            tooltip.style.transform = 'translateX(-50%)';
            
            document.body.appendChild(tooltip);
            this._tooltip = tooltip;
        });
        
        element.addEventListener('mouseleave', function() {
            if (this._tooltip) {
                document.body.removeChild(this._tooltip);
                this._tooltip = null;
            }
        });
    });
    
    // Auto-resize textarea
    const textareas = document.querySelectorAll('textarea');
    textareas.forEach(textarea => {
        textarea.addEventListener('input', function() {
            this.style.height = 'auto';
            this.style.height = (this.scrollHeight) + 'px';
        });
    });
    
    // Check if ML is available
    fetch('/health')
        .then(response => response.json())
        .then(data => {
            const mlToggle = document.getElementById('mlToggle');
            if (mlToggle && !data.ml_loaded) {
                mlToggle.disabled = true;
                mlToggle.parentElement.querySelector('p').textContent = 
                    'ML model not available (run train_model.py first)';
            }
        })
        .catch(error => console.log('Health check failed:', error));
});