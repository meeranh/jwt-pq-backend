mod crypto;
mod jwt;

use axum::{
    extract::Json,
    response::IntoResponse,
    routing::{get, post},
    Router,
};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::time::Instant;
use tower_http::cors::CorsLayer;
use base64::{Engine as _, engine::general_purpose};

use crate::crypto::{
    classical::RSASigner,
    post_quantum::{MLDSASigner, FalconSigner},
    JWTSigner,
};
use crate::jwt::{Algorithm, Claims, builder::JWTBuilder};

#[derive(Debug, Deserialize)]
struct GenerateRequest {
    algorithm: Algorithm,
    claims: Option<Claims>,
}

#[derive(Debug, Serialize)]
struct GenerateResponse {
    success: bool,
    algorithm: String,
    token: String,
    metrics: Metrics,
    key_info: KeyInfo,
}

#[derive(Debug, Serialize)]
struct Metrics {
    token_size_bytes: usize,
    signature_size_bytes: usize,
    generation_time_ns: u128,
    generation_time_ms: f64,
}

#[derive(Debug, Serialize)]
struct KeyInfo {
    public_key_size_bytes: usize,
    private_key_size_bytes: usize,
}

#[derive(Debug, Deserialize)]
struct DecodeRequest {
    token: String,
}

#[derive(Debug, Serialize)]
struct DecodeResponse {
    valid: bool,
    header: Option<serde_json::Value>,
    payload: Option<serde_json::Value>,
    error: Option<String>,
}

#[derive(Debug, Deserialize, Clone)]
struct BenchmarkRequest {
    iterations: usize,
    algorithms: Vec<Algorithm>,
    #[serde(default = "default_warmup")]
    warmup_iterations: usize,
    #[serde(default = "default_payload_size")]
    payload_size: PayloadSize,
}

fn default_warmup() -> usize { 10 }
fn default_payload_size() -> PayloadSize { PayloadSize::Medium }

#[derive(Debug, Deserialize, Clone)]
#[serde(rename_all = "lowercase")]
enum PayloadSize {
    Small,
    Medium,
    Large,
}

#[derive(Debug, Serialize)]
struct BenchmarkResponse {
    metadata: BenchmarkMetadata,
    results: Vec<AlgorithmBenchmark>,
    comparison: Option<Comparison>,
}

#[derive(Debug, Serialize)]
struct BenchmarkMetadata {
    total_iterations: usize,
    warmup_iterations: usize,
    timestamp: String,
    payload_size: String,
}

#[derive(Debug, Serialize)]
struct AlgorithmBenchmark {
    algorithm: String,
    sign_times_ns: Vec<u128>,
    verify_times_ns: Vec<u128>,
    statistics: Statistics,
    token_size_bytes: usize,
    signature_size_bytes: usize,
}

#[derive(Debug, Serialize)]
struct Statistics {
    sign: StatDetails,
    verify: StatDetails,
}

#[derive(Debug, Serialize)]
struct StatDetails {
    mean_ns: f64,
    median_ns: f64,
    min_ns: u128,
    max_ns: u128,
    std_dev_ns: f64,
    ops_per_second: f64,
}

#[derive(Debug, Serialize)]
struct Comparison {
    fastest_sign: String,
    fastest_verify: String,
    smallest_token: String,
    performance_vs_rs256: Vec<ComparisonDetail>,
}

#[derive(Debug, Serialize)]
struct ComparisonDetail {
    algorithm: String,
    sign_speedup: f64,
    verify_speedup: f64,
    token_size_ratio: f64,
}

// Helper function to calculate statistics
fn calculate_stats(times: &[u128]) -> StatDetails {
    if times.is_empty() {
        return StatDetails {
            mean_ns: 0.0,
            median_ns: 0.0,
            min_ns: 0,
            max_ns: 0,
            std_dev_ns: 0.0,
            ops_per_second: 0.0,
        };
    }

    let mut sorted = times.to_vec();
    sorted.sort();
    
    let sum: u128 = times.iter().sum();
    let mean = sum as f64 / times.len() as f64;
    
    let median = if times.len() % 2 == 0 {
        let mid = times.len() / 2;
        (sorted[mid - 1] + sorted[mid]) as f64 / 2.0
    } else {
        sorted[times.len() / 2] as f64
    };
    
    let variance = times.iter()
        .map(|&x| {
            let diff = x as f64 - mean;
            diff * diff
        })
        .sum::<f64>() / times.len() as f64;
    
    let std_dev = variance.sqrt();
    let ops_per_second = 1_000_000_000.0 / mean;
    
    StatDetails {
        mean_ns: mean,
        median_ns: median,
        min_ns: *times.iter().min().unwrap(),
        max_ns: *times.iter().max().unwrap(),
        std_dev_ns: std_dev,
        ops_per_second,
    }
}

fn generate_payload(size: &PayloadSize) -> Claims {
    let data = match size {
        PayloadSize::Small => serde_json::json!({
            "id": 1,
            "type": "small"
        }),
        PayloadSize::Medium => serde_json::json!({
            "id": 1,
            "type": "medium",
            "data": "Lorem ipsum dolor sit amet, consectetur adipiscing elit.",
            "array": [1, 2, 3, 4, 5],
            "nested": {
                "field1": "value1",
                "field2": "value2"
            }
        }),
        PayloadSize::Large => {
            let large_text = "Lorem ipsum dolor sit amet, consectetur adipiscing elit. ".repeat(20);
            serde_json::json!({
                "id": 1,
                "type": "large",
                "data": large_text,
                "array": (0..100).collect::<Vec<i32>>(),
                "nested": {
                    "level1": {
                        "level2": {
                            "level3": {
                                "data": "deep nesting with lots of data"
                            }
                        }
                    }
                },
                "metadata": {
                    "created": "2024-01-01",
                    "modified": "2024-01-02",
                    "tags": ["tag1", "tag2", "tag3", "tag4", "tag5"]
                }
            })
        }
    };
    
    Claims {
        sub: "benchmark-user".to_string(),
        exp: None,
        iat: Some(chrono::Utc::now().timestamp()),
        nbf: None,
        iss: Some("jwt-pq-benchmark".to_string()),
        aud: Some("benchmark".to_string()),
        custom: data,
    }
}

async fn benchmark(Json(req): Json<BenchmarkRequest>) -> impl IntoResponse {
    let mut results = Vec::new();
    let claims = generate_payload(&req.payload_size);
    
    for algorithm in &req.algorithms {
        // Create signer
        let signer: Box<dyn JWTSigner> = match algorithm {
            Algorithm::RS256 | Algorithm::RS512 => {
                match RSASigner::new(*algorithm, 2048) {
                    Ok(s) => Box::new(s),
                    Err(e) => {
                        return Json(serde_json::json!({
                            "error": format!("Failed to create RSA signer: {}", e)
                        }));
                    }
                }
            }
            Algorithm::MLDSA44 | Algorithm::MLDSA65 | Algorithm::MLDSA87 => {
                match MLDSASigner::new(*algorithm) {
                    Ok(s) => Box::new(s),
                    Err(e) => {
                        return Json(serde_json::json!({
                            "error": format!("Failed to create ML-DSA signer: {}", e)
                        }));
                    }
                }
            }
            Algorithm::Falcon512 | Algorithm::Falcon1024 => {
                match FalconSigner::new(*algorithm) {
                    Ok(s) => Box::new(s),
                    Err(e) => {
                        return Json(serde_json::json!({
                            "error": format!("Failed to create Falcon signer: {}", e)
                        }));
                    }
                }
            }
            // Remove the _ => arm since all cases are covered
        };
        
        let mut sign_times = Vec::new();
        let mut verify_times = Vec::new();
        let mut token_size = 0;
        
        // Warmup
        for _ in 0..req.warmup_iterations {
            let builder = JWTBuilder::new(*algorithm).with_claims(claims.clone());
            let _ = builder.build(signer.as_ref());
        }
        
        // Actual benchmark
        for _ in 0..req.iterations {
            let builder = JWTBuilder::new(*algorithm).with_claims(claims.clone());
            
            // Measure signing time
            let start = Instant::now();
            let token = builder.build(signer.as_ref()).unwrap();
            let sign_time = start.elapsed().as_nanos();
            sign_times.push(sign_time);
            
            if token_size == 0 {
                token_size = token.len();
            }
            
            // Measure verification time
            let start = Instant::now();
            let _ = JWTBuilder::verify(&token, signer.as_ref());
            let verify_time = start.elapsed().as_nanos();
            verify_times.push(verify_time);
        }
        
        results.push(AlgorithmBenchmark {
            algorithm: algorithm.to_string(),
            sign_times_ns: sign_times.clone(),
            verify_times_ns: verify_times.clone(),
            statistics: Statistics {
                sign: calculate_stats(&sign_times),
                verify: calculate_stats(&verify_times),
            },
            token_size_bytes: token_size,
            signature_size_bytes: signer.signature_size(),
        });
    }
    
    // Calculate comparison if RS256 is included
    let comparison = if results.iter().any(|r| r.algorithm == "RS256") {
        let rs256_result = results.iter().find(|r| r.algorithm == "RS256").unwrap();
        let rs256_sign_mean = rs256_result.statistics.sign.mean_ns;
        let rs256_verify_mean = rs256_result.statistics.verify.mean_ns;
        let rs256_token_size = rs256_result.token_size_bytes as f64;
        
        let mut comparisons = Vec::new();
        for result in &results {
            if result.algorithm != "RS256" {
                comparisons.push(ComparisonDetail {
                    algorithm: result.algorithm.clone(),
                    sign_speedup: rs256_sign_mean / result.statistics.sign.mean_ns,
                    verify_speedup: rs256_verify_mean / result.statistics.verify.mean_ns,
                    token_size_ratio: result.token_size_bytes as f64 / rs256_token_size,
                });
            }
        }
        
        let fastest_sign = results.iter()
            .min_by(|a, b| a.statistics.sign.mean_ns.partial_cmp(&b.statistics.sign.mean_ns).unwrap())
            .map(|r| r.algorithm.clone())
            .unwrap_or_else(|| "Unknown".to_string());
            
        let fastest_verify = results.iter()
            .min_by(|a, b| a.statistics.verify.mean_ns.partial_cmp(&b.statistics.verify.mean_ns).unwrap())
            .map(|r| r.algorithm.clone())
            .unwrap_or_else(|| "Unknown".to_string());
            
        let smallest_token = results.iter()
            .min_by_key(|a| a.token_size_bytes)
            .map(|r| r.algorithm.clone())
            .unwrap_or_else(|| "Unknown".to_string());
        
        Some(Comparison {
            fastest_sign,
            fastest_verify,
            smallest_token,
            performance_vs_rs256: comparisons,
        })
    } else {
        None
    };
    
    // Remove raw times from response for cleaner output (optional)
    let clean_results: Vec<_> = results.into_iter().map(|mut r| {
        // Comment out these lines if you want to see the raw times
        r.sign_times_ns.clear();
        r.verify_times_ns.clear();
        r
    }).collect();
    
    // Convert to JSON Value
    Json(serde_json::json!({
        "metadata": {
            "total_iterations": req.iterations,
            "warmup_iterations": req.warmup_iterations,
            "timestamp": chrono::Utc::now().to_rfc3339(),
            "payload_size": format!("{:?}", req.payload_size),
        },
        "results": clean_results,
        "comparison": comparison,
    }))
}

async fn benchmark_summary(Json(req): Json<BenchmarkRequest>) -> impl IntoResponse {
    // Just run a quick benchmark with fewer iterations for summary
    let summary_req = BenchmarkRequest {
        iterations: req.iterations.min(10), // Use fewer iterations for quick summary
        algorithms: req.algorithms.clone(),
        warmup_iterations: req.warmup_iterations.min(5),
        payload_size: req.payload_size.clone(),
    };
    
    // Run the benchmark with the modified request
    benchmark(Json(summary_req)).await
}

async fn generate_token(Json(req): Json<GenerateRequest>) -> impl IntoResponse {
    let start = std::time::Instant::now();
    
    let claims = req.claims.unwrap_or_default();
    let builder = JWTBuilder::new(req.algorithm).with_claims(claims);
    
    // Create appropriate signer
    let signer: Box<dyn JWTSigner> = match req.algorithm {
        Algorithm::RS256 | Algorithm::RS512 => {
            match RSASigner::new(req.algorithm, 2048) {
                Ok(signer) => Box::new(signer),
                Err(e) => {
                    return Json(serde_json::json!({
                        "success": false,
                        "error": format!("Failed to create RSA signer: {}", e)
                    }));
                }
            }
        }
        Algorithm::MLDSA44 | Algorithm::MLDSA65 | Algorithm::MLDSA87 => {
            match MLDSASigner::new(req.algorithm) {
                Ok(signer) => Box::new(signer),
                Err(e) => {
                    return Json(serde_json::json!({
                        "success": false,
                        "error": format!("Failed to create ML-DSA signer: {}", e)
                    }));
                }
            }
        }
        Algorithm::Falcon512 | Algorithm::Falcon1024 => {
            match FalconSigner::new(req.algorithm) {
                Ok(signer) => Box::new(signer),
                Err(e) => {
                    return Json(serde_json::json!({
                        "success": false,
                        "error": format!("Failed to create Falcon signer: {}", e)
                    }));
                }
            }
        }
        // REMOVED THE EXTRA CLOSING BRACE HERE AND FIXED THE _ => PATTERN
    };
    
    match builder.build(signer.as_ref()) {
        Ok(token) => {
            let generation_time = start.elapsed().as_nanos();
            
            Json(serde_json::json!({
                "success": true,
                "algorithm": req.algorithm.to_string(),
                "token": token.clone(),
                "metrics": {
                    "token_size_bytes": token.len(),
                    "signature_size_bytes": signer.signature_size(),
                    "generation_time_ns": generation_time,
                    "generation_time_ms": generation_time as f64 / 1_000_000.0,
                },
                "key_info": {
                    "public_key_size_bytes": signer.public_key_size(),
                    "private_key_size_bytes": signer.private_key_size(),
                }
            }))
        }
        Err(e) => {
            Json(serde_json::json!({
                "success": false,
                "error": format!("Failed to generate token: {}", e)
            }))
        }
    }
}

async fn decode_token(Json(req): Json<DecodeRequest>) -> impl IntoResponse {
    let parts: Vec<&str> = req.token.split('.').collect();
    
    if parts.len() != 3 {
        return Json(DecodeResponse {
            valid: false,
            header: None,
            payload: None,
            error: Some("Invalid JWT format - expected 3 parts".to_string()),
        });
    }
    
    // Decode header
    let header = match general_purpose::URL_SAFE_NO_PAD.decode(parts[0]) {
        Ok(bytes) => {
            match serde_json::from_slice::<serde_json::Value>(&bytes) {
                Ok(json) => Some(json),
                Err(e) => {
                    return Json(DecodeResponse {
                        valid: false,
                        header: None,
                        payload: None,
                        error: Some(format!("Failed to parse header: {}", e)),
                    });
                }
            }
        }
        Err(e) => {
            return Json(DecodeResponse {
                valid: false,
                header: None,
                payload: None,
                error: Some(format!("Failed to decode header: {}", e)),
            });
        }
    };
    
    // Decode payload
    let payload = match general_purpose::URL_SAFE_NO_PAD.decode(parts[1]) {
        Ok(bytes) => {
            match serde_json::from_slice::<serde_json::Value>(&bytes) {
                Ok(json) => Some(json),
                Err(e) => {
                    return Json(DecodeResponse {
                        valid: false,
                        header,
                        payload: None,
                        error: Some(format!("Failed to parse payload: {}", e)),
                    });
                }
            }
        }
        Err(e) => {
            return Json(DecodeResponse {
                valid: false,
                header,
                payload: None,
                error: Some(format!("Failed to decode payload: {}", e)),
            });
        }
    };
    
    Json(DecodeResponse {
        valid: true,
        header,
        payload,
        error: None,
    })
}

async fn health() -> impl IntoResponse {
    Json(serde_json::json!({
        "status": "healthy",
        "timestamp": chrono::Utc::now().to_rfc3339(),
        "algorithms_available": [
            "RS256", "RS512", 
            "ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
            "Falcon-512", "Falcon-1024"
        ],
        "endpoints": {
            "GET /health": "Health check",
            "POST /generate": "Generate JWT token",
            "POST /decode": "Decode JWT token (without verification)",
            "POST /benchmark": "Run performance benchmark"
        }
    }))
}

#[tokio::main]
async fn main() {
    // Initialize logger (optional - comment out if you don't want logs)
    env_logger::init();

    // Build router
    let app = Router::new()
        .route("/health", get(health))
        .route("/generate", post(generate_token))
        .route("/decode", post(decode_token))
        .route("/benchmark", post(benchmark))
        .route("/benchmark-summary", post(benchmark_summary))
        .layer(CorsLayer::permissive());

    // Start server
    let addr = SocketAddr::from(([127, 0, 0, 1], 3000));
    println!("🚀 JWT PQ Backend Server");
    println!("📍 Running on http://{}", addr);
    println!("📚 Available endpoints:");
    println!("   GET  /health    - Health check");
    println!("   POST /generate  - Generate JWT token");
    println!("   POST /decode    - Decode JWT token");
    println!("   POST /benchmark - Run performance benchmark");
    println!("\n🔐 Supported algorithms: RS256, RS512");
    println!("⏳ Post-quantum algorithms coming soon!");
    
    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    axum::serve(listener, app).await.unwrap();
}
