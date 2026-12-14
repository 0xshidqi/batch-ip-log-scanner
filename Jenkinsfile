// Declarative Jenkins pipeline (Project Activity 4).
// Jenkins job type: "Pipeline script from SCM" pointing to this repository.
// Trigger: GitHub webhook (push events) or "Poll SCM" (H/5 * * * *).
// Requires an agent with Python 3 installed.
pipeline {
    agent any

    options {
        timestamps()
        timeout(time: 10, unit: 'MINUTES')
    }

    triggers {
        pollSCM('H/5 * * * *')   // fallback if no webhook is available
    }

    stages {
        stage('Checkout') {
            steps { checkout scm }
        }

        stage('Prepare') {
            steps {
                sh 'python3 --version'
                // No third-party dependencies: the app uses only the standard library.
            }
        }

        stage('Unit tests') {
            steps {
                sh 'python3 -m unittest discover -s tests -v'
            }
        }

        stage('Smoke test') {
            steps {
                sh '''
                    python3 ip_log_scanner.py sample_network.log build_report.csv
                    python3 ip_log_scanner.py sample_network.log build_report.json --format json --unique
                '''
            }
        }

        stage('Deploy (test environment)') {
            // Optional: only on main. "Deployment" here = archiving the tool + sample report.
            when { branch 'main' }
            steps {
                archiveArtifacts artifacts: 'ip_log_scanner.py, build_report.*', fingerprint: true
            }
        }
    }

    post {
        success { echo 'Pipeline PASSED' }
        failure { echo 'Pipeline FAILED - check the unit test output above' }
    }
}
