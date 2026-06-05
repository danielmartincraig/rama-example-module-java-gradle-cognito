# Production environment configuration

environment                = "production"
aws_region                 = "us-east-1"
backend_service_instance_type    = "t4g.micro"
instance_count            = 1
vpc_cidr                   = "10.1.0.0/16"
enable_detailed_monitoring = false
root_volume_size           = 60
project_name               = "example"

# S3 key for the Rama runtime archive within the deploy bucket
rama_s3_key                = "rama/rama-latest.zip"


