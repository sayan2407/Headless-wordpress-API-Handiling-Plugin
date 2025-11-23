<?php
/*
Plugin Name: Headless Auth API
Description: Custom Login & Register API for Headless React
Version: 1.0
*/

if ( ! defined( 'ABSPATH' ) )
exit;

require_once __DIR__ . '/vendor/autoload.php';
use Firebase\JWT\JWT;
use Firebase\JWT\Key;

add_action( "rest_api_init", "register_api" );

function register_api () {

    // register
    register_rest_route( "headless/v1", "/register", [
        'methods'    =>  'POST',
        'callback'  =>  'head_register',
        'permission_callback'   =>  '__return_true'
    ] );

    // login
     register_rest_route( "headless/v1", "/login", [
        'methods'    =>  'POST',
        'callback'  =>  'head_login',
        'permission_callback'   =>  '__return_true'
    ] );
}

/**
 * Registration callback
 * @param WP_REST_Request $req
 * @return array{message: string, status: string, user_id: mixed|WP_Error}
 */
function head_register( WP_REST_Request $req ) {
    $username = sanitize_text_field( $req->get_param( 'username' ) );
    $email = sanitize_text_field( $req->get_param( 'email' ) );
    $password = sanitize_text_field( $req->get_param( 'password' ) );

    if ( username_exists( $username ) ) {
        return new WP_Error( 'exists', "username already exists", [ 
            'status'    =>  400
         ] );
    }

    if ( email_exists( $email ) ) {
        return new WP_Error( 'exists', "Email address already exists", [ 
            'status'    =>  400
         ] );
    }

    $user_id = wp_create_user( $username, $password, $email );

    return [
        'status'    =>  'success',
        'message'   => 'User Registered',
        'user_id'   =>  $user_id
    ];

}

function head_login ( WP_REST_Request $req ) {
    $username = sanitize_text_field ( $req->get_param('username') );
    $password = $req->get_param( 'password' );

    $user = wp_authenticate( $username, $password );

    if ( is_wp_error( $user ) ) {
        return new WP_Error( "Invalid", "Invalid Username", [
            'status'    =>  401
        ] );
    }

    $secret = JWT_SECRET;

    $payload = [
        'iss' => get_site_url(),
        'iat'   =>  time(),
        'exp'   =>  time() + ( 86400 ), //24 Hours 
        'user_id'   =>  $user->ID
    ];

    $token = JWT::encode( $payload, $secret, 'HS256' );

    return [
        'status' => 'success',
        'token' => $token,
        'user' => [
            'id' => $user->ID,
            'name' => $user->display_name,
            'email' => $user->user_email
        ]
    ];


}