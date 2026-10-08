// Small LOCAL list of frequently imitated brands. `name` is the token we look
// for in hostnames; `domains` are registrable domains we treat as that brand's own.
// This is a similarity aid, not a reputation database.
export const BRANDS = Object.freeze([
  { name: 'paypal', display: 'PayPal', domains: ['paypal.com', 'paypal.me', 'paypalobjects.com'] },
  { name: 'google', display: 'Google', domains: ['google.com', 'google.co.in', 'google.co.uk', 'gmail.com', 'googleapis.com', 'gstatic.com', 'googleusercontent.com', 'goo.gl', 'youtube.com'] },
  { name: 'microsoft', display: 'Microsoft', domains: ['microsoft.com', 'microsoftonline.com', 'live.com', 'office.com', 'outlook.com', 'windows.com', 'azure.com'] },
  { name: 'apple', display: 'Apple', domains: ['apple.com', 'icloud.com'] },
  { name: 'amazon', display: 'Amazon', domains: ['amazon.com', 'amazon.in', 'amazon.co.uk', 'amazonaws.com', 'amzn.to'] },
  { name: 'facebook', display: 'Facebook', domains: ['facebook.com', 'fb.com', 'fb.me'] },
  { name: 'instagram', display: 'Instagram', domains: ['instagram.com'] },
  { name: 'netflix', display: 'Netflix', domains: ['netflix.com'] },
  { name: 'whatsapp', display: 'WhatsApp', domains: ['whatsapp.com', 'whatsapp.net', 'wa.me'] },
  { name: 'linkedin', display: 'LinkedIn', domains: ['linkedin.com', 'lnkd.in'] },
  { name: 'dropbox', display: 'Dropbox', domains: ['dropbox.com'] },
  { name: 'github', display: 'GitHub', domains: ['github.com', 'githubusercontent.com', 'github.io'] },
  { name: 'paytm', display: 'Paytm', domains: ['paytm.com'] },
  { name: 'flipkart', display: 'Flipkart', domains: ['flipkart.com'] },
])
