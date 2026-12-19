# Azure SecureVault Lab

A Python Flask-based secure notes application designed for **Azure App Service, Azure Key Vault, Azure SQL Database, encryption, Managed Identity, and Microsoft Sentinel security monitoring**.

## Features

- User Registration and Login
- Secure Password Hashing (PBKDF2-SHA256)
- Secure Notes Management
- AES-256-GCM Data Encryption
- RSA-OAEP-256 Key Wrapping using Azure Key Vault
- Azure Key Vault Secret Management
- Managed Identity Authentication
- Azure SQL Database Integration
- Application Insights Telemetry
- Security Event and Audit Logging
- CSRF Protection and Secure Session Cookies
- Application Health Check (`/selftest`)

## Architecture

```text
             User / Browser
                   |
                  HTTPS
                   |
                   v
            Azure App Service
              (Flask App)
                   |
          +--------+---------+
          |                  |
          v                  v
     Azure Key Vault    Azure SQL Database
          |                  |
          |                  |
          v                  v
   Encryption Keys     Encrypted Notes
   and Secrets
          |
          v
   Application Insights
          |
          v
   Log Analytics Workspace
          |
          v
    Microsoft Sentinel
```

## Technologies Used

- Python / Flask
- Azure App Service
- Azure Key Vault
- Azure SQL Database
- Azure Managed Identity
- AES-256-GCM Encryption
- RSA-OAEP-256 Key Wrapping
- Azure Application Insights
- Log Analytics Workspace
- Microsoft Sentinel
  
## Web Page GUI
<img width="1298" height="509" alt="4" src="https://github.com/user-attachments/assets/a7878235-ac7a-41dc-b50b-9a01cbc9642e" />
<img width="1309" height="601" alt="5" src="https://github.com/user-attachments/assets/78e9fc67-55a7-4447-9f18-9658bfbe5ad8" />
<img width="1005" height="646" alt="6" src="https://github.com/user-attachments/assets/0d06a8fa-cb26-465f-9563-5ed22e1b50ef" />
<img width="1301" height="536" alt="1" src="https://github.com/user-attachments/assets/d72bdcd5-0580-4a78-a702-e1c31a32cf38" />
<img width="1265" height="650" alt="2" src="https://github.com/user-attachments/assets/c97a1444-c2cb-4c62-bc10-905dc909d469" />
<img width="1295" height="613" alt="3" src="https://github.com/user-attachments/assets/b18121a2-2142-4ab3-a8c4-ec6ed7474f84" />
