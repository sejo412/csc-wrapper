package cmd

import (
	"log"

	"github.com/sejo412/csc-wrapper/internal/app"
	"github.com/spf13/cobra"
)

// downCmd represents the down command
var downCmd = &cobra.Command{
	Use:   "down",
	Short: "Disconnect from VPN-Server",
	Long:  "Disconnect from VPN-Server\n",
	Run: func(cmd *cobra.Command, args []string) {
		a, err := app.NewAppWithConfig(configFile)
		if err != nil {
			log.Fatalf("error init app: %v", err)
		}
		if err = a.Disconnect(); err != nil {
			log.Fatalf("error down: %v", err)
		}
	},
}

func init() {
	rootCmd.AddCommand(downCmd)
}
