import os
class Config:
    LOG_LEVEL = os.getenv('LOG_LEVEL', 'INFO').upper()
    S3_BUCKET = os.environ['S3_BUCKET']
    KMS_READ_ROLE = os.getenv('KMS_READ_ROLE', 'kms-insights-app-xa-reader')