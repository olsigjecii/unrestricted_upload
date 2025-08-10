use actix_multipart::Multipart;
use actix_web::{App, Error, HttpResponse, HttpServer, middleware::Logger, web};
use futures_util::TryStreamExt;
use log;
use sanitize_filename::sanitize;
use std::fs;
use std::io::Write;
use std::path::Path;
use uuid::Uuid; // <-- Add this import

const MAX_FILE_SIZE: usize = 1024 * 1024 * 5; // 5 MB

// --- VULNERABLE HANDLER ---
async fn vulnerable_upload(mut payload: Multipart) -> Result<HttpResponse, Error> {
    let upload_dir = "./static/uploads/vulnerable";
    // **FIX**: Handle potential I/O errors gracefully instead of panicking.
    if fs::create_dir_all(upload_dir).is_err() {
        log::error!("Failed to create vulnerable upload directory");
        return Err(actix_web::error::ErrorInternalServerError(
            "Could not create upload directory.",
        ));
    }

    while let Some(mut field) = payload.try_next().await? {
        let original_filename = {
            let content_disposition = field.content_disposition();
            content_disposition.get_filename().map_or_else(
                || Uuid::new_v4().to_string(),
                |name| sanitize(name.to_string()),
            )
        };

        let mut file_data = Vec::new();
        while let Some(chunk) = field.try_next().await? {
            file_data.extend_from_slice(&chunk);
        }

        let filepath = format!("{}/{}", upload_dir, &original_filename);

        web::block(move || -> std::io::Result<()> {
            let mut f = std::fs::File::create(filepath)?;
            f.write_all(&file_data)
        })
        .await??;

        let public_url = format!("/static/uploads/vulnerable/{}", &original_filename);
        println!("Vulnerable file uploaded to: {}", public_url);
        return Ok(HttpResponse::Ok().json({
            serde_json::json!({
                "message": "File uploaded to a vulnerable endpoint!",
                "url": public_url
            })
        }));
    }

    Ok(HttpResponse::BadRequest().body("File upload failed."))
}

// --- SECURE HANDLER ---
async fn secure_upload(mut payload: Multipart) -> Result<HttpResponse, Error> {
    const ALLOWED_MIME_TYPES: &[&str] = &["image/jpeg", "image/png", "image/gif"];
    const ALLOWED_EXTENSIONS: &[&str] = &["jpg", "jpeg", "png", "gif"];

    let upload_dir = "./static/uploads/secure";
    // **FIX**: Handle potential I/O errors gracefully instead of panicking.
    if fs::create_dir_all(upload_dir).is_err() {
        log::error!("Failed to create secure upload directory");
        return Err(actix_web::error::ErrorInternalServerError(
            "Could not create upload directory.",
        ));
    }

    while let Some(mut field) = payload.try_next().await? {
        let original_filename = match field.content_disposition().get_filename() {
            Some(name) => name.to_string(),
            None => return Ok(HttpResponse::BadRequest().body("Filename not found in request.")),
        };

        let extension = Path::new(&original_filename)
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("");

        if !ALLOWED_EXTENSIONS.contains(&extension.to_lowercase().as_str()) {
            return Ok(HttpResponse::BadRequest().json({
                serde_json::json!({
                    "error": "File extension not allowed.",
                    "allowed_extensions": ALLOWED_EXTENSIONS
                })
            }));
        }

        let mut file_data = Vec::new();
        while let Some(chunk) = field.try_next().await? {
            file_data.extend_from_slice(&chunk);
        }

        if file_data.is_empty() {
            return Ok(HttpResponse::BadRequest().body("Empty file uploaded."));
        }

        let mime_type = mime_guess::from_path(&original_filename)
            .first_or_octet_stream()
            .to_string();
        if !ALLOWED_MIME_TYPES.contains(&mime_type.as_str()) {
            return Ok(HttpResponse::BadRequest().json({
                serde_json::json!({
                    "error": "File content type not allowed.",
                    "detected_mime": mime_type,
                    "allowed_mimes": ALLOWED_MIME_TYPES
                })
            }));
        }

        let new_filename = format!("{}.{}", Uuid::new_v4(), extension);
        let filepath = format!("{}/{}", upload_dir, &new_filename);

        web::block(move || -> std::io::Result<()> {
            let mut f = std::fs::File::create(filepath)?;
            f.write_all(&file_data)
        })
        .await??;

        let public_url = format!("/static/uploads/secure/{}", &new_filename);
        println!("Secure file uploaded to: {}", public_url);
        return Ok(HttpResponse::Ok().json({
            serde_json::json!({
                "message": "File uploaded securely!",
                "url": public_url,
                "filename": new_filename
            })
        }));
    }

    Ok(HttpResponse::BadRequest().body("File upload failed."))
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    env_logger::init_from_env(env_logger::Env::new().default_filter_or("info"));

    println!("Starting server at http://127.0.0.1:8080");

    HttpServer::new(|| {
        App::new()
            .wrap(Logger::default())
            .route("/vulnerable/upload", web::post().to(vulnerable_upload))
            .route("/secure/upload", web::post().to(secure_upload))
            .service(actix_files::Files::new("/static", "./static").show_files_listing())
            .app_data(web::PayloadConfig::new(MAX_FILE_SIZE))
    })
    .bind(("127.0.0.1", 8080))?
    .run()
    .await
}
