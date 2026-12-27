# Sample Ruby Zendesk client snippet (no real secrets)
require "zendesk_api"

client = ZendeskAPI::Client.new do |config|
  config.url = "https://samplehelp.zendesk.com/api/v2"
  config.username = ENV["ZENDESK_EMAIL"]
  config.token = ENV["ZENDESK_API_TOKEN"]
end

def fetch_sample_and_routing(client, start_time)
  client.connection.get("/api/v2/incremental/users/sample.json?start_time=#{start_time}")
  client.connection.get("/api/v2/incremental/routing/attribute_values.json?start_time=#{start_time}")
end
