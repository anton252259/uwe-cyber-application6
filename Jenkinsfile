pipeline {
    agent any

    options {
        timestamps()
    }

    stages {
        stage('Build') {
            steps {
                sh '''
                    cd /home/uwe/uwe-cyber-application6
                    docker compose config -q
                    docker compose build
                '''
            }
        }

        stage('Test') {
            steps {
                sh '''
                    cd /home/uwe/uwe-cyber-application6
                    python3 tests/ci_checks.py test
                '''
            }
        }

        stage('Security Check (SAST & DAST)') {
            steps {
                sh '''
                    cd /home/uwe/uwe-cyber-application6
                    python3 tests/ci_checks.py sast
                    python3 tests/ci_checks.py dast
                '''
            }
        }

        stage('Deploy') {
            steps {
                sh '''
                    cd /home/uwe/uwe-cyber-application6
                    docker compose up -d
                    docker compose ps
                '''
            }
        }
    }

    post {
        success {
            echo 'CI/CD pipeline completed: Build, Test, SAST/DAST, and Deploy succeeded.'
        }
        failure {
            echo 'CI/CD pipeline failed. Check stage console output for details.'
        }
    }
}
