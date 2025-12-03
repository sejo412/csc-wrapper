package cmd

import (
	"log"

	"github.com/sejo412/csc-wrapper/internal/app"
	"github.com/spf13/cobra"
)

// upCmd represents the up command
var upCmd = &cobra.Command{
	Use:   "up",
	Short: "Connect to VPN-server",
	Long:  "Connect to VPN-server\n",
	Run: func(cmd *cobra.Command, args []string) {
		a, err := app.NewAppWithConfig(configFile)
		if err != nil {
			log.Fatalf("error init app: %v", err)
		}
		a.Out = out
		if err = a.Connect(); err != nil {
			log.Fatalf("error up: %v", err)
		}
	},
}

func init() {
	rootCmd.AddCommand(upCmd)
	upCmd.Flags().StringVarP(&out, "out", "o", defaultReportFile(), "report file")
}
